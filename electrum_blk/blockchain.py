# Electrum - lightweight Bitcoin client
# Copyright (C) 2012 thomasv@ecdsa.org
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import hashlib
import os
import threading
import time
from typing import Optional, Dict, Mapping, Sequence, TYPE_CHECKING
from pathlib import Path


def getPoWHash(header_bytes: bytes) -> bytes:
    return hashlib.scrypt(header_bytes, salt=header_bytes, n=1024, r=1, p=1, dklen=32)

from . import util
from .bitcoin import hash_encode
from .crypto import sha256d
from . import constants
from .util import bfh, with_lock
from .logging import Logger

if TYPE_CHECKING:
    from .simple_config import SimpleConfig


HEADER_SIZE = 80  # bytes
CHUNK_SIZE = 2016  # num headers in a difficulty retarget period


class MissingHeader(Exception):
    pass


class InvalidHeader(Exception):
    pass


def serialize_header(header_dict: dict) -> bytes:
    s = (
        int.to_bytes(header_dict['version'], length=4, byteorder="little", signed=False)
        + bfh(header_dict['prev_block_hash'])[::-1]
        + bfh(header_dict['merkle_root'])[::-1]
        + int.to_bytes(int(header_dict['timestamp']), length=4, byteorder="little", signed=False)
        + int.to_bytes(int(header_dict['bits']), length=4, byteorder="little", signed=False)
        + int.to_bytes(int(header_dict['nonce']), length=4, byteorder="little", signed=False))
    return s


def deserialize_header(s: bytes, height: int) -> dict:
    if not s:
        raise InvalidHeader('Invalid header: {}'.format(s))
    if len(s) != HEADER_SIZE:
        raise InvalidHeader('Invalid header length: {}'.format(len(s)))
    h = {}
    h['version'] = int.from_bytes(s[0:4], byteorder='little')
    h['prev_block_hash'] = hash_encode(s[4:36])
    h['merkle_root'] = hash_encode(s[36:68])
    h['timestamp'] = int.from_bytes(s[68:72], byteorder='little')
    h['bits'] = int.from_bytes(s[72:76], byteorder='little')
    h['nonce'] = int.from_bytes(s[76:80], byteorder='little')
    h['block_height'] = height
    return h


def hash_header(header: Optional[dict]) -> str:
    if header is None:
        return '0' * 64
    if header.get('prev_block_hash') is None:
        header['prev_block_hash'] = '00'*32
    # Blackcoin: scrypt for v1-6 (PoW), SHA256d for v7+
    if header.get('version', 0) > 6:
        return hash_raw_header(serialize_header(header))
    else:
        return hash_encode(getPoWHash(serialize_header(header)))


def hash_raw_header(header: bytes) -> str:
    assert isinstance(header, bytes)
    return hash_encode(sha256d(header))


def pow_hash_header(header: dict) -> str:
    return hash_encode(getPoWHash(serialize_header(header)))


# block hash -> chain work; up to and including that block
_CHAINWORK_CACHE = {
    "0000000000000000000000000000000000000000000000000000000000000000": 0,  # virtual block at height -1
}  # type: Dict[str, int]


class BlockchainManager(Logger):

    def __init__(self, *, headers_dir: Path):
        Logger.__init__(self)
        self.headers_dir = headers_dir
        self.forks_dir = headers_dir / 'forks'
        util.make_dir(self.forks_dir)

        # key: blockhash hex at forkpoint
        # the chain at some key is the best chain that includes the given hash
        self.blockchains = {}  # type: Dict[str, Blockchain]
        self.blockchains_lock = threading.RLock()  # lock order: take this last; so after Blockchain.lock

        self._read_blockchains()
        self._init_headers_file_for_best_chain()
        self.logger.info(f"blockchains {list(map(lambda b: b.forkpoint, self.blockchains.values()))}")

    @classmethod
    def from_config(cls, config: 'SimpleConfig') -> 'BlockchainManager':
        headers_dir = util.get_headers_dir(config)
        return cls(headers_dir=Path(headers_dir))

    def _read_blockchains(self):
        best_chain = Blockchain(
            bc_mgr=self,
            forkpoint=0,
            parent=None,
            forkpoint_hash=constants.net.GENESIS,
            prev_hash=None,
        )
        self.blockchains[constants.net.GENESIS] = best_chain

        # consistency checks
        if best_chain.size() > 0:
            header_0 = best_chain.read_header(0)
            max_cp = constants.net.max_checkpoint()
            chain_height = best_chain.height()
            cps = constants.net.CHECKPOINTS
            cp_heights = sorted(
                (int(h_str) for h_str, expected_hash in cps.items()
                 if expected_hash and expected_hash != "0" and int(h_str) <= chain_height),
                reverse=True,
            )
            cp_invalid = False
            if cp_heights:
                zero_hdr = bytes(HEADER_SIZE)
                with open(best_chain.path(), 'rb') as f:
                    for h in cp_heights:
                        f.seek(h * HEADER_SIZE)
                        raw = f.read(HEADER_SIZE)
                        if len(raw) < HEADER_SIZE or raw == zero_hdr:
                            continue
                        if hash_header(deserialize_header(raw, h)) != cps[str(h)]:
                            cp_invalid = True
                            break
                        if h <= max_cp:
                            break  # checked highest non-sparse header <= max_cp
            if (header_0 is not None and hash_header(header_0) != constants.net.GENESIS) or cp_invalid:
                self.logger.warning("[blockchain] deleting best chain due to genesis or checkpoint hash mismatch.")
                best_chain.path().unlink()
                best_chain.update_size()
        if best_chain.height() > constants.net.max_checkpoint():
            header_after_cp = best_chain.read_header(constants.net.max_checkpoint()+1)
            if not header_after_cp or not best_chain.can_connect(header_after_cp, check_height=False):
                self.logger.warning("[blockchain] deleting best chain. cannot connect header after last cp to last cp.")
                best_chain.path().unlink()
                best_chain.update_size()

        # forks
        # files are named as: fork2_{forkpoint}_{prev_hash}_{first_hash}
        l = filter(lambda x: x.startswith('fork2_') and '.' not in x, os.listdir(self.forks_dir))
        l = sorted(l, key=lambda x: int(x.split('_')[1]))  # sort by forkpoint

        for filename in l:
            self._instantiate_chain(filename)

    def _instantiate_chain(self, filename: str):
        __, forkpoint, prev_hash, first_hash = filename.split('_')
        forkpoint = int(forkpoint)
        prev_hash = (64-len(prev_hash)) * "0" + prev_hash  # left-pad with zeroes
        first_hash = (64-len(first_hash)) * "0" + first_hash
        # forks below the max checkpoint are not allowed
        if forkpoint <= constants.net.max_checkpoint():
            self._delete_chain(filename, "deleting fork below max checkpoint")
            return
        # find parent (sorting by forkpoint guarantees it's already instantiated)
        for parent in self.blockchains.values():
            if parent.check_hash(forkpoint - 1, prev_hash):
                break
        else:
            self._delete_chain(filename, "cannot find parent for chain")
            return
        b = Blockchain(
            bc_mgr=self,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=first_hash,
            prev_hash=prev_hash,
        )
        # consistency checks
        h = b.read_header(b.forkpoint)
        if first_hash != hash_header(h):
            self._delete_chain(filename, "incorrect first hash for chain")
            return
        if not b.parent.can_connect(h, check_height=False):
            self._delete_chain(filename, "cannot connect chain to parent")
            return
        chain_id = b.get_id()
        assert first_hash == chain_id, (first_hash, chain_id)
        self.blockchains[chain_id] = b

    def _delete_chain(self, filename: str, reason: str):
        self.logger.info(f"[blockchain] deleting chain {filename}: {reason}")
        file = self.forks_dir / filename
        file.unlink()

    def _init_headers_file_for_best_chain(self):
        b = self.get_best_chain()
        filename = b.path()
        cp = constants.net.max_checkpoint()
        length = HEADER_SIZE * (cp + 1) if cp > 0 else 0
        if not filename.exists() or filename.stat().st_size < length:
            with open(filename, 'rb+' if filename.exists() else 'wb') as f:
                if length > 0:
                    f.seek(length - 1)
                    f.write(b'\x00')
            util.ensure_sparse_file(filename)
        with b.lock:
            b.update_size()

    def get_best_chain(self) -> 'Blockchain':
        return self.blockchains[constants.net.GENESIS]

    def check_header(self, header: dict) -> Optional['Blockchain']:
        """Returns the most-work Blockchain that contains header, or None."""
        if type(header) is not dict:
            return None
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.forkpoint > header['block_height']:
                # Chains that fork off at greater-height-than the header also contain it,
                # via their parent. In that case we want to return the parent instead!
                continue
            if b.check_header(header):
                return b
        return None

    def can_connect(self, header: dict) -> Optional['Blockchain']:
        """Returns the Blockchain that has a tip that directly links up
        with header, or None.
        """
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.can_connect(header):
                return b
        return None

    def get_chains_that_contain_header(self, height: int, header_hash: str) -> Sequence['Blockchain']:
        """Returns a list of Blockchains that contain header, best chain first."""
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        chains = [chain for chain in chains
                  if chain.check_hash(height=height, header_hash=header_hash)]
        chains = sorted(chains, key=lambda x: x.get_chainwork(), reverse=True)
        return chains


class Blockchain(Logger):
    """
    Manages blockchain headers and their verification
    """

    def __init__(
        self,
        *,
        bc_mgr: 'BlockchainManager',
        forkpoint: int,
        parent: Optional['Blockchain'],
        forkpoint_hash: str,
        prev_hash: Optional[str],
    ):
        assert isinstance(forkpoint_hash, str) and len(forkpoint_hash) == 64, forkpoint_hash
        assert (prev_hash is None) or (isinstance(prev_hash, str) and len(prev_hash) == 64), prev_hash
        # assert (parent is None) == (forkpoint == 0)
        if 0 < forkpoint <= constants.net.max_checkpoint():
            raise Exception(f"cannot fork below max checkpoint. forkpoint: {forkpoint}")
        Logger.__init__(self)
        self.bc_mgr = bc_mgr
        if parent is not None:
            assert bc_mgr is parent.bc_mgr
        self.forkpoint = forkpoint  # height of first header
        self.parent = parent
        self._forkpoint_hash = forkpoint_hash  # blockhash at forkpoint. "first hash"
        self._prev_hash = prev_hash  # blockhash immediately before forkpoint
        self.lock = threading.RLock()
        self.update_size()

    @property
    def checkpoints(self):
        return constants.net.CHECKPOINTS

    @classmethod
    def is_protocol_v1_retargeting_fixed(cls, timestamp: int, net=None) -> bool:
        net = net or constants.net
        return timestamp > net.FIRST_POSV1RF_BLOCK_TIME and timestamp != 1395631999

    @classmethod
    def is_protocol_v2(cls, timestamp: int, net=None) -> bool:
        net = net or constants.net
        return timestamp > net.FIRST_POSV2_BLOCK_TIME and timestamp != 1407053678

    @classmethod
    def is_protocol_v3(cls, timestamp: int, net=None) -> bool:
        net = net or constants.net
        return timestamp > net.FIRST_POSV3_BLOCK_TIME and timestamp != 1444028400

    @classmethod
    def is_protocol_v3_1(cls, timestamp: int, net=None) -> bool:
        net = net or constants.net
        return timestamp > net.FIRST_POSV3_1_BLOCK_TIME and timestamp != 1713938400

    @classmethod
    def ispos(cls, header: dict) -> bool:
        """Check if block is Proof-of-Stake."""
        if constants.net is constants.BitcoinRegtest:
            return False
        if header.get('block_height', 0) > constants.net.LAST_POW_BLOCK:
            return True
        if header.get('version', 0) > 6:
            return header.get('nonce', 0) == 0
        return False

    def get_max_child(self) -> Optional[int]:
        children = self.get_direct_children()
        return max([x.forkpoint for x in children]) if children else None

    def get_max_forkpoint(self) -> int:
        """Returns the max height where there is a fork
        related to this chain.
        """
        mc = self.get_max_child()
        return mc if mc is not None else self.forkpoint

    def get_direct_children(self) -> Sequence['Blockchain']:
        with self.bc_mgr.blockchains_lock:
            return list(filter(lambda y: y.parent==self, self.bc_mgr.blockchains.values()))

    def get_parent_heights(self) -> Mapping['Blockchain', int]:
        """Returns map: (parent chain -> height of last common block)"""
        with self.lock, self.bc_mgr.blockchains_lock:
            result = {self: self.height()}
            chain = self
            while True:
                parent = chain.parent
                if parent is None: break
                result[parent] = chain.forkpoint - 1
                chain = parent
            return result

    def get_height_of_last_common_block_with_chain(self, other_chain: 'Blockchain') -> int:
        last_common_block_height = 0
        our_parents = self.get_parent_heights()
        their_parents = other_chain.get_parent_heights()
        for chain in our_parents:
            if chain in their_parents:
                h = min(our_parents[chain], their_parents[chain])
                last_common_block_height = max(last_common_block_height, h)
        return last_common_block_height

    @with_lock
    def get_branch_size(self) -> int:
        return self.height() - self.get_max_forkpoint() + 1

    def get_name(self) -> str:
        max_fp = self.get_max_forkpoint()
        try:
            name_hash = self.get_hash(max_fp)
        except MissingHeader:
            return constants.net.GENESIS.lstrip('0')[0:10]
        if not name_hash:
            return constants.net.GENESIS.lstrip('0')[0:10]
        return name_hash.lstrip('0')[0:10]

    def check_header(self, header: dict) -> bool:
        header_hash = hash_header(header)
        height = header['block_height']
        return self.check_hash(height, header_hash)

    def check_hash(self, height: int, header_hash: str) -> bool:
        """Returns whether the hash of the block at given height
        is the given hash.
        """
        assert isinstance(header_hash, str) and len(header_hash) == 64, header_hash  # hex
        try:
            return header_hash == self.get_hash(height)
        except Exception:
            return False

    def fork(parent, header: dict) -> 'Blockchain':
        if not parent.can_connect(header, check_height=False):
            raise Exception("forking header does not connect to parent chain")
        forkpoint = header['block_height']
        max_reorg = constants.net.MAX_REORG_DEPTH
        if max_reorg and parent.height() - forkpoint >= max_reorg:
            raise InvalidHeader(f"fork depth {parent.height() - forkpoint} >= MAX_REORG_DEPTH ({max_reorg})")
        self = Blockchain(
            bc_mgr=parent.bc_mgr,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=hash_header(header),
            prev_hash=parent.get_hash(forkpoint-1),
        )
        self.assert_headers_file_available(parent.path())
        open(self.path(), 'w+').close()
        self.update_size()
        self.save_header(header)
        # put into global dict. note that in some cases
        # save_header might have already put it there but that's OK
        chain_id = self.get_id()
        with parent.bc_mgr.blockchains_lock:
            parent.bc_mgr.blockchains[chain_id] = self
        return self

    @with_lock
    def height(self) -> int:
        return self.forkpoint + self.size() - 1

    @with_lock
    def size(self) -> int:
        return self._size

    @with_lock
    def update_size(self) -> None:
        p = self.path()
        self._size = os.path.getsize(p)//HEADER_SIZE if p.exists() else 0

    @classmethod
    def verify_header(cls, header: dict, prev_hash: str, target: int, expected_header_hash: str=None) -> str:
        _hash = hash_header(header)
        if expected_header_hash and expected_header_hash != _hash:
            raise InvalidHeader("hash mismatches with expected: {} vs {}".format(expected_header_hash, _hash))
        if prev_hash != header.get('prev_block_hash'):
            raise InvalidHeader("prev hash mismatch: %s vs %s" % (prev_hash, header.get('prev_block_hash')))
        if constants.net is constants.BitcoinRegtest:
            return _hash

        height = header.get('block_height', 0)
        version = header.get('version', 0)
        timestamp = header.get('timestamp', 0)
        is_v2 = cls.is_protocol_v2(timestamp)

        # Blackcoin Core CheckBlockHeader: block version rules
        if height == 0:
            if version != 1:
                raise InvalidHeader(f"bad genesis block version {version}")
        elif is_v2:
            if version < 7 or version >= 0x80000000:
                raise InvalidHeader(f"bad block version {version} at height {height} (Protocol V2 requires version >= 7)")
        else:
            if not (1 <= version <= 6):
                raise InvalidHeader(f"bad pre-V2 block version {version} at height {height}")

        is_pos = cls.ispos(header)

        # Blackcoin Core ContextualCheckBlockHeader / CheckStakeBlockTimestamp: stake timestamp mask in Protocol V2+
        if is_pos and is_v2 and hasattr(constants.net, 'STAKE_TIMESTAMP_MASK'):
            if (timestamp & constants.net.STAKE_TIMESTAMP_MASK) != 0:
                raise InvalidHeader(f"stake timestamp mask violation at height {height}")

        # Blackcoin Core ContextualCheckBlockHeader: difficulty target (nBits) check for both PoS and PoW
        if target > 0 or (is_pos and not constants.net.TESTNET and height > constants.net.max_checkpoint() + 2):
            bits = cls.target_to_bits(target)
            if bits != header.get('bits'):
                raise InvalidHeader("bits mismatch: %s vs %s at height %d" % (bits, header.get('bits'), height))

        # Blackcoin Core HasValidProofOfWork / CheckProofOfWork:
        # Per-header ceiling is POS_LIMIT (not POS_LIMITV2), because the very first
        # V2 block (e.g. mainnet 319001) has is_v2(timestamp)==True while its nBits
        # was computed from prev_timestamp (pre-V2 -> POS_LIMIT).
        # Exact POS_LIMITV2 clamping is enforced in get_target() via prev_timestamp.
        hdr_target = cls.bits_to_target(header.get('bits'))
        max_limit = constants.net.POS_LIMIT if is_pos else constants.net.POW_LIMIT
        if hdr_target > max_limit:
            raise InvalidHeader(f"bits target exceeds limit at height {height}")
        if not is_pos and (height == 0 or version > 6):
            if int(pow_hash_header(header), 16) > hdr_target:
                raise InvalidHeader(f"insufficient proof of work at height {height}")
        return _hash

    def verify_chunk(self, index: int, data: bytes) -> None:
        start_height = index * CHUNK_SIZE
        num = len(data) // HEADER_SIZE
        if (index + 1) * CHUNK_SIZE - 1 <= constants.net.max_checkpoint() and num != CHUNK_SIZE:
            raise InvalidHeader(f"incomplete chunk {index} inside checkpoint region ({num} != {CHUNK_SIZE})")

        prev_header = None
        pprev_header = None
        if index != 0:
            prev_header = self.read_header(start_height - 1)
            pprev_header = self.read_header(start_height - 2)
            if prev_header is not None:
                prev_header_hash = hash_header(prev_header)
            elif str(start_height - 1) in self.checkpoints and self.checkpoints[str(start_height - 1)] != "0":
                prev_header_hash = self.checkpoints[str(start_height - 1)]
            else:
                raise InvalidHeader(f"missing previous header at height {start_height - 1}")
        else:
            prev_header_hash = '00' * 32
        # Track up to the last two headers per PoS/PoW type within this unsaved chunk
        # so hybrid PoW/PoS target walks (e.g. testnet) hit memory instead of sparse disk gaps.
        in_chunk_by_type: dict[bool, list[dict]] = {True: [], False: []}
        for i in range(num):
            height = start_height + i
            raw_header = data[i*HEADER_SIZE : (i+1)*HEADER_SIZE]
            header = deserialize_header(raw_header, height)
            hdr_ispos = self.ispos(header)
            if prev_header is not None and pprev_header is not None:
                target = self.get_target(
                    height, ispos=hdr_ispos, prev=prev_header, pprev=pprev_header,
                    in_chunk_by_type=in_chunk_by_type, chunk_start=start_height,
                )
            elif height <= 2:
                target = constants.net.POW_LIMIT
            elif height - 2 <= constants.net.max_checkpoint():
                target = 0
            else:
                raise MissingHeader(height - 1 if prev_header is None else height - 2)
            expected_hash = constants.net.GENESIS if height == 0 else self.checkpoints.get(str(height))
            if expected_hash == "0":
                expected_hash = None
            prev_header_hash = self.verify_header(header, prev_header_hash, target, expected_header_hash=expected_hash)
            in_chunk_by_type[hdr_ispos].append(header)
            if len(in_chunk_by_type[hdr_ispos]) > 2:
                del in_chunk_by_type[hdr_ispos][0]
            pprev_header = prev_header
            prev_header = header

    @with_lock
    def path(self) -> Path:
        if self.parent is None:
            return self.bc_mgr.headers_dir / 'blockchain_headers'
        else:
            assert self.forkpoint > 0, self.forkpoint
            prev_hash = self._prev_hash.lstrip('0')
            first_hash = self._forkpoint_hash.lstrip('0')
            basename = f'fork2_{self.forkpoint}_{prev_hash}_{first_hash}'
            return self.bc_mgr.forks_dir / basename

    @with_lock
    def save_chunk(self, index: int, chunk: bytes):
        assert index >= 0, index
        chunk_within_checkpoint_region = constants.net.max_checkpoint() > 0 and (index * CHUNK_SIZE) <= constants.net.max_checkpoint()
        # chunks in checkpoint region are the responsibility of the 'main chain'
        if chunk_within_checkpoint_region and self.parent is not None:
            main_chain = self.bc_mgr.get_best_chain()
            main_chain.save_chunk(index, chunk)
            return

        delta_height = (index * CHUNK_SIZE - self.forkpoint)
        delta_bytes = delta_height * HEADER_SIZE
        # if this chunk contains our forkpoint, only save the part after forkpoint
        # (the part before is the responsibility of the parent)
        if delta_bytes < 0:
            chunk = chunk[-delta_bytes:]
            delta_bytes = 0
        truncate = (delta_bytes + len(chunk) >= self._size * HEADER_SIZE) or not chunk_within_checkpoint_region
        self.write(chunk, delta_bytes, truncate)
        self.swap_with_parent()

    def swap_with_parent(self) -> None:
        with self.lock, self.bc_mgr.blockchains_lock:
            # do the swap; possibly multiple ones
            cnt = 0
            while True:
                old_parent = self.parent
                if not self._swap_with_parent():
                    break
                # make sure we are making progress
                cnt += 1
                if cnt > len(self.bc_mgr.blockchains):
                    raise Exception(f'swapping fork with parent too many times: {cnt}')
                # we might have become the parent of some of our former siblings
                for old_sibling in old_parent.get_direct_children():
                    if self.check_hash(old_sibling.forkpoint - 1, old_sibling._prev_hash):
                        old_sibling.parent = self

    def _swap_with_parent(self) -> bool:
        """Check if this chain became stronger than its parent, and swap
        the underlying files if so. The Blockchain instances will keep
        'containing' the same headers, but their ids change and so
        they will be stored in different files."""
        if self.parent is None:
            return False
        if self.parent.get_chainwork() >= self.get_chainwork():
            return False
        max_reorg = constants.net.MAX_REORG_DEPTH
        if max_reorg and self.parent.height() - self.forkpoint >= max_reorg:
            self.logger.warning(f"refusing swap: fork depth {self.parent.height() - self.forkpoint} >= MAX_REORG_DEPTH ({max_reorg})")
            return False
        self.logger.info(f"swapping {self.forkpoint} {self.parent.forkpoint}")
        parent_branch_size = self.parent.height() - self.forkpoint + 1
        forkpoint = self.forkpoint  # type: Optional[int]
        parent = self.parent  # type: Optional[Blockchain]
        child_old_id = self.get_id()
        parent_old_id = parent.get_id()
        # swap files
        # child takes parent's name
        # parent's new name will be something new (not child's old name)
        self.assert_headers_file_available(self.path())
        child_old_name = self.path()
        with open(self.path(), 'rb') as f:
            my_data = f.read()
        self.assert_headers_file_available(parent.path())
        assert forkpoint > parent.forkpoint, (f"forkpoint of parent chain ({parent.forkpoint}) "
                                              f"should be at lower height than children's ({forkpoint})")
        with open(parent.path(), 'rb') as f:
            f.seek((forkpoint - parent.forkpoint)*HEADER_SIZE)
            parent_data = f.read(parent_branch_size*HEADER_SIZE)
        self.write(parent_data, 0)
        parent.write(my_data, (forkpoint - parent.forkpoint)*HEADER_SIZE)
        # swap parameters
        self.parent, parent.parent = parent.parent, self  # type: Optional[Blockchain], Optional[Blockchain]
        self.forkpoint, parent.forkpoint = parent.forkpoint, self.forkpoint
        self._forkpoint_hash, parent._forkpoint_hash = parent._forkpoint_hash, hash_header(deserialize_header(parent_data[:HEADER_SIZE], forkpoint))
        self._prev_hash, parent._prev_hash = parent._prev_hash, self._prev_hash
        # parent's new name
        os.replace(child_old_name, parent.path())
        self.update_size()
        parent.update_size()
        # update pointers
        blockchains = self.bc_mgr.blockchains
        blockchains.pop(child_old_id, None)
        blockchains.pop(parent_old_id, None)
        blockchains[self.get_id()] = self
        blockchains[parent.get_id()] = parent
        return True

    def get_id(self) -> str:
        return self._forkpoint_hash

    def assert_headers_file_available(self, path: Path):
        if path.exists():
            return
        elif not self.bc_mgr.headers_dir.exists():
            raise FileNotFoundError('Electrum headers_dir does not exist. Was it deleted while running?')
        else:
            raise FileNotFoundError('Cannot find headers file but headers_dir is there. Should be at {}'.format(path))

    @with_lock
    def write(self, data: bytes, offset: int, truncate: bool = True, *, fsync: bool = True) -> None:
        filename = self.path()
        self.assert_headers_file_available(filename)
        with open(filename, 'rb+') as f:
            if truncate and offset != self._size * HEADER_SIZE:
                f.seek(offset)
                f.truncate()
            f.seek(offset)
            f.write(data)
            if fsync:
                f.flush()
                os.fsync(f.fileno())
        self.update_size()

    @with_lock
    def save_header(self, header: dict) -> None:
        delta = header.get('block_height') - self.forkpoint
        data = serialize_header(header)
        # headers are only _appended_ to the end:
        assert delta == self.size(), (delta, self.size())
        assert len(data) == HEADER_SIZE
        # note: we don't fsync, to improve perf. losing headers at end of file is ok.
        self.write(data, delta*HEADER_SIZE, fsync=False)
        self.swap_with_parent()

    @with_lock
    def read_header(self, height: int) -> Optional[dict]:
        if height < 0:
            return
        if height < self.forkpoint:
            return self.parent.read_header(height)
        if height > self.height():
            return
        delta = height - self.forkpoint
        name = self.path()
        self.assert_headers_file_available(name)
        with open(name, 'rb') as f:
            f.seek(delta * HEADER_SIZE)
            h = f.read(HEADER_SIZE)
            if len(h) < HEADER_SIZE:
                raise Exception('Expected to read a full header. This was only {} bytes'.format(len(h)))
        if h == bytes([0])*HEADER_SIZE:
            return None
        return deserialize_header(h, height)

    def header_at_tip(self) -> Optional[dict]:
        """Return latest header."""
        height = self.height()
        return self.read_header(height)

    def is_tip_stale(self) -> bool:
        STALE_DELAY = 8 * 60 * 60  # in seconds
        header = self.header_at_tip()
        if not header:
            return True
        # note: We check the timestamp only in the latest header.
        #       The Bitcoin consensus has a lot of leeway here:
        #       - needs to be greater than the median of the timestamps of the past 11 blocks, and
        #       - up to at most 2 hours into the future compared to local clock
        #       so there is ~2 hours of leeway in either direction
        if header['timestamp'] + STALE_DELAY < time.time():
            return True
        return False

    def get_hash(self, height: int) -> str:
        if height == -1:
            return '0000000000000000000000000000000000000000000000000000000000000000'
        elif height == 0:
            if self.height() < 0:
                raise MissingHeader(0)
            return constants.net.GENESIS
        header = self.read_header(height)
        if header is not None:
            return hash_header(header)
        if height <= self.height() and str(height) in self.checkpoints and self.checkpoints[str(height)] != "0":
            return self.checkpoints[str(height)]
        raise MissingHeader(height)

    @with_lock
    def get_missing_checkpoint_chunks(self, max_count: int = 10) -> Sequence[int]:
        if getattr(self, '_backfill_complete', False):
            return []
        cp = constants.net.max_checkpoint()
        if cp <= 0:
            self._backfill_complete = True
            return []
        num_cp_chunks = (cp + 1) // CHUNK_SIZE
        missing = []
        start_idx = getattr(self, '_next_backfill_chunk_idx', 0)
        for idx in range(start_idx, num_cp_chunks):
            if self.read_header(idx * CHUNK_SIZE) is None or self.read_header((idx + 1) * CHUNK_SIZE - 1) is None:
                missing.append(idx)
                if len(missing) >= max_count:
                    break
            elif not missing:
                self._next_backfill_chunk_idx = idx + 1
        if not missing:
            self._next_backfill_chunk_idx = num_cp_chunks
            self._backfill_complete = True
        return missing

    # Blackcoin
    @classmethod
    def get_limit(cls, prev_timestamp: int, net, ispos: bool):
        if ispos:
            if cls.is_protocol_v2(prev_timestamp, net):
                return net.POS_LIMITV2
            else:
                return net.POS_LIMIT
        else:
            return net.POW_LIMIT

    @with_lock
    def _find_prev_header_of_type(self, max_height: int, ispos: bool) -> Optional[dict]:
        """Walk backwards from max_height (inclusive) using buffered 80 KiB reads
        to find the most recent header matching `ispos` (or genesis at height 0).
        Avoids per-block open/seek/read syscalls across long PoS/PoW gaps on hybrid
        testnet chains (which otherwise stall the asyncio event loop).
        Returns None if a sparse/missing gap is encountered before a match.
        """
        if max_height < 0:
            return None
        if max_height < self.forkpoint:
            return self.parent._find_prev_header_of_type(max_height, ispos)
        if max_height > self.height():
            return None
        net = constants.net
        name = self.path()
        self.assert_headers_file_available(name)
        batch_headers = 1024  # 80 KiB per read
        empty_hdr = bytes(HEADER_SIZE)
        with open(name, 'rb') as f:
            cur_h = max_height
            while cur_h >= self.forkpoint:
                start_h = max(self.forkpoint, cur_h - batch_headers + 1)
                count = cur_h - start_h + 1
                f.seek((start_h - self.forkpoint) * HEADER_SIZE)
                buf = f.read(count * HEADER_SIZE)
                if len(buf) != count * HEADER_SIZE:
                    return None
                for i in range(count - 1, -1, -1):
                    h = start_h + i
                    off = i * HEADER_SIZE
                    raw = buf[off : off + HEADER_SIZE]
                    if raw == empty_hdr:
                        return None
                    if h == 0:
                        return deserialize_header(raw, 0)
                    if net is constants.BitcoinRegtest:
                        hdr_ispos = False
                    elif h > net.LAST_POW_BLOCK:
                        hdr_ispos = True
                    else:
                        ver = int.from_bytes(raw[0:4], 'little', signed=True)
                        nonce = int.from_bytes(raw[76:80], 'little')
                        hdr_ispos = (ver > 6 and nonce == 0)
                    if hdr_ispos == ispos:
                        return deserialize_header(raw, h)
                cur_h = start_h - 1
        if self.parent is not None:
            return self.parent._find_prev_header_of_type(self.forkpoint - 1, ispos)
        return None

    # Blackcoin
    def get_target(
        self,
        height: int,
        ispos: bool,
        prev=None,
        pprev=None,
        in_chunk_by_type: Optional[Mapping[bool, Sequence[dict]]] = None,
        chunk_start: Optional[int] = None,
    ) -> int:
        net = constants.net

        if height <= 2:
            return net.POW_LIMIT if not ispos else 0

        if not prev:
            prev = self.read_header(height - 1)
        if not pprev:
            pprev = self.read_header(height - 2)
        if not prev:
            raise MissingHeader(height - 1)
        if not pprev:
            raise MissingHeader(height - 2)
        # In Protocol V1 (version <= 6) below LAST_POW_BLOCK, 80-byte headers do not distinguish PoW from PoS
        if not (height - 2 > net.LAST_POW_BLOCK or (prev.get('version', 0) > 6 and pprev.get('version', 0) > 6)):
            return 0
        if ispos != self.ispos(prev) or ispos != self.ispos(pprev):
            # Blackcoin Core GetLastBlockIndex(pindexLast, fProofOfStake): walk backwards to find
            # the last two blocks of the same PoS/PoW type when headers are available on disk.
            # Uses in-chunk cache + buffered backward reads to avoid stalling on long PoS/PoW gaps.
            last_ts = prev.get('timestamp')
            prev_h = prev.get('block_height', height - 1)
            pprev_h = pprev.get('block_height', height - 2)

            def _find_prev(max_h: int) -> Optional[dict]:
                if max_h < 0:
                    return None
                if in_chunk_by_type is not None:
                    for hdr in reversed(in_chunk_by_type.get(ispos, ())):
                        if hdr.get('block_height', -1) <= max_h:
                            return hdr
                if prev_h <= max_h and self.ispos(prev) == ispos:
                    return prev
                if pprev_h <= max_h and self.ispos(pprev) == ispos:
                    return pprev
                disk_max_h = max_h
                if chunk_start is not None and max_h >= chunk_start:
                    # Nothing in [chunk_start, max_h] matched in_chunk_by_type.
                    if chunk_start == 0:
                        return {'block_height': 0}  # genesis sentinel
                    disk_max_h = chunk_start - 1
                return self._find_prev_header_of_type(disk_max_h, ispos)

            cur = _find_prev(prev_h)
            if cur is None:
                return 0
            cur_h = cur.get('block_height', 0)
            if cur_h == 0:
                return self.get_limit(last_ts, net, ispos)
            prev = cur
            cur = _find_prev(cur_h - 1)
            if cur is None:
                return 0
            if cur.get('block_height', 0) == 0:
                return self.get_limit(last_ts, net, ispos)
            pprev = cur

        # New target
        new_target = self.bits_to_target(prev.get('bits'))
        prev_timestamp = prev.get('timestamp')

        # Limit adjustment step
        nTargetSpacing = net.TARGET_SPACING if self.is_protocol_v2(prev_timestamp, net) else net.TARGET_SPACING_V1
        nActualSpacing = prev_timestamp - pprev.get('timestamp')

        if self.is_protocol_v1_retargeting_fixed(prev_timestamp, net) and nActualSpacing < 0:
            nActualSpacing = nTargetSpacing
        if self.is_protocol_v3(prev_timestamp, net) and nActualSpacing > nTargetSpacing * 10:
            nActualSpacing = nTargetSpacing * 10

        # Retarget
        nInterval = net.TARGET_TIMESPAN // nTargetSpacing
        new_target *= ((nInterval - 1) * nTargetSpacing + nActualSpacing + nActualSpacing)
        new_target //= ((nInterval + 1) * nTargetSpacing)

        target_limit = self.get_limit(prev_timestamp, net, ispos)
        if new_target <= 0 or new_target > target_limit:
            new_target = target_limit
        new_target = self.bits_to_target(self.target_to_bits(new_target))
        return new_target

    @classmethod
    def bits_to_target(cls, bits: int) -> int:
        # arith_uint256::SetCompact in Bitcoin Core
        if not (0 <= bits < (1 << 32)):
            raise InvalidHeader(f"bits should be uint32. got {bits!r}")
        bitsN = (bits >> 24) & 0xff
        bitsBase = bits & 0x7fffff
        if bitsN <= 3:
            target = bitsBase >> (8 * (3-bitsN))
        else:
            target = bitsBase << (8 * (bitsN-3))
        if target != 0 and bits & 0x800000 != 0:
            # Bit number 24 (0x800000) represents the sign of N
            raise InvalidHeader("target cannot be negative")
        if (target != 0 and
                (bitsN > 34 or
                 (bitsN > 33 and bitsBase > 0xff) or
                 (bitsN > 32 and bitsBase > 0xffff))):
            raise InvalidHeader("target has overflown")
        return target

    @classmethod
    def target_to_bits(cls, target: int) -> int:
        # arith_uint256::GetCompact in Bitcoin Core
        # see https://github.com/bitcoin/bitcoin/blob/7fcf53f7b4524572d1d0c9a5fdc388e87eb02416/src/arith_uint256.cpp#L223
        c = target.to_bytes(length=32, byteorder='big')
        bitsN = len(c)
        while bitsN > 0 and c[0] == 0:
            c = c[1:]
            bitsN -= 1
            if len(c) < 3:
                c += b'\x00'
        bitsBase = int.from_bytes(c[:3], byteorder='big')
        if bitsBase >= 0x800000:
            bitsN += 1
            bitsBase >>= 8
        return bitsN << 24 | bitsBase

    @classmethod
    def get_block_work(cls, header: dict) -> int:
        target = cls.bits_to_target(header['bits'])
        work = ((2 ** 256 - target - 1) // (target + 1)) + 1
        return work

    # Blackcoin
    @with_lock
    def get_chainwork(self, height=None) -> int:
        if height is None:
            height = max(0, self.height())
        if constants.net is constants.BitcoinRegtest:
            return height
        cp = constants.net.max_checkpoint()
        if height <= cp:
            return height
        cp_hash = self.get_hash(cp)
        if cp_hash not in _CHAINWORK_CACHE:
            _CHAINWORK_CACHE[cp_hash] = cp
        work_to_add = []
        cur_height = height
        while cur_height > cp:
            hdr = self.read_header(cur_height)
            if hdr is None:
                raise MissingHeader(cur_height)
            h_hash = hash_header(hdr)
            if h_hash in _CHAINWORK_CACHE:
                cached_work = _CHAINWORK_CACHE[h_hash]
                break
            work_to_add.append((h_hash, self.get_block_work(hdr)))
            cur_height -= 1
        else:
            cached_work = _CHAINWORK_CACHE[cp_hash]
        total = cached_work
        for h_hash, w in reversed(work_to_add):
            total += w
            _CHAINWORK_CACHE[h_hash] = total
        return total

    def can_connect(self, header: Optional[dict], *, check_height: bool = True) -> bool:
        if header is None:
            return False
        height = header['block_height']
        if check_height and self.height() != height - 1:
            return False
        if height == 0:
            return hash_header(header) == constants.net.GENESIS
        try:
            prev_hash = self.get_hash(height - 1)
        except Exception:
            return False
        if prev_hash != header.get('prev_block_hash'):
            return False
        try:
            target = self.get_target(height, ispos=self.ispos(header))
        except MissingHeader:
            if height - 2 <= constants.net.max_checkpoint():
                target = 0
            else:
                return False
        try:
            expected_hash = self.checkpoints.get(str(height))
            if expected_hash == "0":
                expected_hash = None
            self.verify_header(header, prev_hash, target, expected_header_hash=expected_hash)
        except BaseException as e:
            return False
        return True

    def connect_chunk(self, idx: int, data: bytes) -> bool:
        assert idx >= 0, idx
        try:
            self.verify_chunk(idx, data)
            self.save_chunk(idx, data)
            return True
        except BaseException as e:
            self.logger.info(f'verify_chunk idx {idx} failed: {repr(e)}')
            return False

    def get_checkpoints(self):
        # for each chunk, store the hash of the last block and the target after the chunk
        cp = {}
        n = self.height() // CHUNK_SIZE
        for index in range(n):
            height = (index + 1) * CHUNK_SIZE - 1
            blockhash = self.get_hash(height)
            cp[height] = blockhash
        return cp
