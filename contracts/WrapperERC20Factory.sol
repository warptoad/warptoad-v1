// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {WrapperERC20} from "./WrapperERC20.sol";
import {TokenMetadata} from "./libraries/TokenMetadata.sol";
import {IWrapperFactory} from "./interfaces/IWrapperFactory.sol";
import {IWarptoad} from "./interfaces/IWarptoad.sol";
import {IChainConfig, ChainInfo} from "./interfaces/IChainConfig.sol";

import {keccak31Byte} from "./Warptoad.sol";

// TODO rename wrapper factory in warptoad.sol and i protocol to token factory or token minter.
// you can also make a warptoad native token so you never need to deal with wrapping
// this contract obviously is a wrapper tho!
event Wrapped(
    address indexed underlying,
    address wrapper,
    address indexed to,
    uint256 amount
);
event UnWrapped(
    address indexed underlying,
    address wrapper,
    address indexed to,
    uint256 amount
);

/**
 * this guy stores underlying tokens and creates new wrapper tokens
 * @title
 * @author
 * @notice WARNING ONLY DEPLOY WITH CREATE2
 * To unshield the token crosschain, an immutableWrapperFactory needs to be there on the other chain
 * at the SAME ADDRESS. With CREATE2 this is easy to ensure.
 * With regular CREATE from EOA it's easy to fuck up,
 * regular CREATE from contract and bad actors can STEAL FUNDS.
 * Exactly like in the wintermute incident on optmism, but then here every user will be effected
 */
contract WrapperFactory is IWrapperFactory, ReentrancyGuard {
    using SafeERC20 for IERC20;

    struct Underlying {
        address contractAddr;
        uint64 gigaIndex;
    }

    struct UnderlyingInfo {
        string name;
        string symbol;
        uint8 decimals;
    }
    // added gigaIndex because technically token can be deployed to the same address on multiple chains
    /// @notice the wrapper of `underlying` as wrapped on chain `gigaIndex`: this chain's for tokens wrapped here,
    /// another chain's for wrappers a bridged unshield deployed here
    mapping(address underlying => mapping(uint64 gigaIndex => address wrapper)) public wrappers;
    /// @notice what a wrapper redeems for and on which chain, zero for anything this factory did not deploy
    mapping(address wrapper => Underlying underlying) public underlyings;
    /// @notice inverse of `_hashAssetArgs`, written once per deployed wrapper. Lets a wallet go from the
    /// `wrapperAssetHash` in `Warptoad.assetSources` to the wrapper, and from there to everything else by view calls
    mapping(uint256 wrapperAssetHash => address wrapper) public wrapperOf;

    string symbolPreFix;
    string namePreFix;
    string public chainSymbol;
    string public chainName;

    address immutable warptoad;
    uint64 immutable gigaIndex;
    // 2 packs of 3 giga index ranges each, see Warptoad._isInGigaRanges
    uint256 immutable packedGigaRanges0;
    uint256 immutable packedGigaRanges1;

    error OnlyWarptoad(address inCorrectCaller);

    /**
     * @param _symbolPreFix, _namePreFix: same on every chain, ex "wt" and "Warptoad"
     * @param _chainConfig: see ChainConfig.sol. chainSymbol and chainName come from there based on `block.chainid`
     * so this constructor has no chain specific args and the init code is the same on every chain
     * @param _packedGigaRanges0, _packedGigaRanges1: the giga indexes (chains) every wrapper of this factory trusts,
     * see Warptoad._isInGigaRanges for how they are packed. They go into every assetId. Pass the same ones on every
     * chain, they are in the init code. One set of ranges per factory on purpose: all wrappers share this contract's
     * balance of underlying tokens, so a wrapper with weaker ranges could drain the others
     */
    constructor(
        string memory _symbolPreFix,
        string memory _namePreFix,
        address _warptoad,
        address _chainConfig,
        // what gigaIndexes/chains are trusted by wrapper
        uint256 _packedGigaRanges0,
        uint256 _packedGigaRanges1
    ) {
        symbolPreFix = _symbolPreFix;
        namePreFix = _namePreFix;
        ChainInfo memory _chain = IChainConfig(_chainConfig).info();
        chainSymbol = _chain.chainSymbol;
        chainName = _chain.chainName;
        warptoad = _warptoad;
        gigaIndex = IWarptoad(warptoad).gigaIndex();
        packedGigaRanges0 = _packedGigaRanges0;
        packedGigaRanges1 = _packedGigaRanges1;

    }

    // Takes a symbol like USDC -> wtUSDC@eth for example on L1
    // Maybe wt:USDC@eth, wt:USDC:eth
    function _formatTokenSymbol(
        string memory _baseTokenSymbol
    ) private view returns (string memory) {
        return string.concat(symbolPreFix, _baseTokenSymbol, "@", chainSymbol);
    }

    // Takes a name like "USD Coin " -> "Wrapped Warptoad USD Coin Ethereum"  for example on L1
    function _formatTokenName(
        string memory _baseTokenName
    ) private view returns (string memory) {
        return
            string.concat(
                "Wrapped ",
                namePreFix,
                " ",
                _baseTokenName,
                " ",
                chainName
            );
    }

    function getUnderlyingInfo(
        address _underlying
    ) public view returns (UnderlyingInfo memory) {
        return
            UnderlyingInfo(
                _formatTokenName(TokenMetadata.nameOf(_underlying)),
                _formatTokenSymbol(TokenMetadata.symbolOf(_underlying)),
                TokenMetadata.decimalsOf(_underlying)
            );
    }

    /// @dev the address `_deploy` will give these args, without deploying. Same CREATE2 formula and constant salt
    function _computeWrapperAddress(
        address _underlying,
        uint64 _gigaIndex,
        UnderlyingInfo memory underlyingInfo
    ) private view returns (address) {
        bytes32 _initCodeHash = keccak256(
            abi.encodePacked(
                type(WrapperERC20).creationCode,
                abi.encode(
                    _underlying,
                    _gigaIndex,
                    underlyingInfo.name,
                    underlyingInfo.symbol,
                    underlyingInfo.decimals
                )
            )
        );
        return Create2.computeAddress(bytes32(0), _initCodeHash);
    }

    function _deploy(
        address _underlying,
        uint64 _gigaIndex,
        UnderlyingInfo memory underlyingInfo
    ) private returns (address) {
        // CREATE2 so the wrapper lands on the same address on every chain this factory is deployed on.
        // The address commits to the init code, so to all constructor args. That is what makes
        // `_deployedWrapper == _wrapper` in unShield actually verify the args. Salt can be constant
        address _wrapper = address(
            new WrapperERC20{salt: bytes32(0)}(
                _underlying,
                _gigaIndex,
                underlyingInfo.name,
                underlyingInfo.symbol,
                underlyingInfo.decimals
            )
        );
        underlyings[_wrapper] = Underlying({
            contractAddr: _underlying,
            gigaIndex: _gigaIndex
        });
        wrappers[_underlying][_gigaIndex] = _wrapper;
        
        // so wallets can find this asset's preimage from its assetId. Once per wrapper instead of a check per shield
        uint256 _wrapperAssetHash = _hashAssetArgs(_wrapper, _underlying);
        wrapperOf[_wrapperAssetHash] = _wrapper;
        IWarptoad(warptoad).registerAsset(
            packedGigaRanges0,
            packedGigaRanges1,
            _wrapperAssetHash
        );
        return _wrapper;
    }

    function _deposit(
        address _underlying,
        address _from,
        uint256 _amount
    ) private {
        IERC20(_underlying).safeTransferFrom(_from, address(this), _amount);
    }

    function _withdraw(
        address _underlying,
        address _to,
        uint256 _amount
    ) private {
        IERC20(_underlying).safeTransfer(_to, _amount);
    }

    function _mint(address _wrapper, address _to, uint256 _amount) private {
        WrapperERC20(_wrapper).mint(_to, _amount);
    }

    function _burn(address _wrapper, address _from, uint256 _amount) private {
        WrapperERC20(_wrapper).burn(_from, _amount);
    }

    // WARNING fee on transfer tokens and rebase tokens dont work here and will be INSOLVENT
    function wrap(
        address _underlying,
        uint256 _amount,
        address _to
    ) external nonReentrant returns (address) {
        uint64 _gigaIndex = gigaIndex;
        address _wrapper = wrappers[_underlying][_gigaIndex];
        if (_wrapper == address(0)) {
            _wrapper = _deploy(
                _underlying,
                _gigaIndex,
                getUnderlyingInfo(_underlying)
            );
        }
        _deposit(_underlying, msg.sender, _amount);
        _mint(_wrapper, _to, _amount);

        emit Wrapped(_underlying, _wrapper, _to, _amount);
        return _wrapper;
    }

    function unWrap(
        address _wrapper,
        uint256 _amount,
        address _to
    ) external nonReentrant returns (address) {
        Underlying memory _underlying = underlyings[_wrapper];
        require(
            _underlying.contractAddr != address(0),
            "no underlying token found for this wrapper"
        );
        require(
            _underlying.gigaIndex == gigaIndex,
            "only unwrap on the same wrapperFactory on the same chain/gigaIndex"
        );

        _burn(_wrapper, msg.sender, _amount);
        _withdraw(_underlying.contractAddr, _to, _amount);

        emit UnWrapped(_underlying.contractAddr, _wrapper, _to, _amount);
        return _underlying.contractAddr;
    }

    function _decodeAssetArgs(
        bytes memory _wrapperArgs
    ) public pure returns (address, address) {
        // only the first 2 fields of `_wrapperArgs`, the rest (name, symbol, decimals, origin gigaIndex) is only
        // needed when the wrapper has to be deployed, see `_decodeWrapperInfo`.
        // both _wrapper and _underlying here to save on a expensive mapping lookup!
        (address _wrapper, address _underlying) = abi.decode(
            _wrapperArgs,
            (address, address)
        );
        return (_wrapper, _underlying);
    }

    function _decodeWrapperInfo(
        bytes memory _wrapperArgs
    ) private pure returns (UnderlyingInfo memory, uint64) {
        // TODO can we save a bit of gas by making _decodeAssetArgs return the left over bytes?
        // then decoding those so we dont spend on the 2 addresses?
        (
            ,
            ,
            string memory _name,
            string memory _symbol,
            uint8 _decimals,
            uint64 _gigaIndex
        ) = abi.decode(
                _wrapperArgs,
                (address, address, string, string, uint8, uint64)
            );
        return (UnderlyingInfo(_name, _symbol, _decimals), _gigaIndex);
    }

    function _hashArgs(
        bytes memory _wrapperArgs
    ) public pure returns (uint256) {
        return keccak31Byte(_wrapperArgs);
    }

    function _hashAssetArgs(address _wrapper, address _underlying ) public pure  returns (uint256) {
        return  keccak31Byte(abi.encode(_wrapper, _underlying));
    }

    function gigaIndexRanges() external view returns (uint256, uint256) {
        return (packedGigaRanges0, packedGigaRanges1);
    }

    modifier onlyWarptoad() {
        if (msg.sender != warptoad) {
            revert OnlyWarptoad(msg.sender);
        }
        _;
    }

    function shield(
        address _from,
        uint256 _amount,
        bytes memory _args
    ) external onlyWarptoad returns (uint256,uint256,uint256) {
        (address _wrapper, address _underlying) = _decodeAssetArgs(_args);
        _burn(_wrapper, _from, _amount);
        return (_hashAssetArgs(_wrapper, _underlying), packedGigaRanges0, packedGigaRanges1);
    }

    function unShield(
        address _recipient,
        uint256 _amount,
        bytes memory _args
    ) external onlyWarptoad returns (uint256,uint256,uint256) {
        (address _wrapper, address _underlying) = _decodeAssetArgs(_args);
        // wrapper does not exist it always means it was bridged. And the orginal underlying is on another chain
        if (_wrapper.code.length == 0) {
            (
                UnderlyingInfo memory underlyingInfo,
                uint64 _gigaIndex
            ) = _decodeWrapperInfo(_args);
            // check before deploying so wrong args revert without paying for the deploy
            require(
                _computeWrapperAddress(
                    _underlying,
                    _gigaIndex,
                    underlyingInfo
                ) == _wrapper,
                "deployed wrapper does not match expected wrapper from assetId, please make sure _wrapperArgs contains exactly `_name,  _symbol, _decimals, _gigaIndex` of the wrapper on the orginal chain"
            );
            _deploy(_underlying, _gigaIndex, underlyingInfo);
        }
        _mint(_wrapper, _recipient, _amount);
        return (_hashAssetArgs(_wrapper, _underlying), packedGigaRanges0, packedGigaRanges1);
    }
}
