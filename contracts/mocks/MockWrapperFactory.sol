// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev Test-only wrapper factory that burns nothing: only says which giga index ranges it trusts, to exercise
/// what `Warptoad.shield` does with them. See test/ClaudesLilGigaRanges.test.ts
contract MockWrapperFactory {
    uint256 public packedGigaRanges0;
    uint256 public packedGigaRanges1;

    function setGigaIndexRanges(uint256 _packedGigaRanges0, uint256 _packedGigaRanges1) external {
        packedGigaRanges0 = _packedGigaRanges0;
        packedGigaRanges1 = _packedGigaRanges1;
    }

    function shield(address, uint256, bytes memory) external view returns (uint256, uint256, uint256) {
        return (1, packedGigaRanges0, packedGigaRanges1);
    }
}
