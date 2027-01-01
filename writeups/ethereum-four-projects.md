# Quantum-vulnerable crypto in Ethereum tooling

Jan 1, 2027 · Olugboja Kehinde

*A look at four Ethereum projects*

## Summary

A scan of four public Ethereum projects found quantum-vulnerable cryptography referenced in 21 of 723 files, mostly elliptic-curve signatures. These are files that name an algorithm directly, so the true number that depend on one is likely higher. The elliptic-curve findings are expected, because Ethereum accounts use ECDSA. The practical step is to know where signatures are checked and to make that method replaceable.

## Why Ethereum tooling is exposed

Ethereum relies on elliptic-curve cryptography, which a large enough quantum computer running Shor’s algorithm could break. No such computer exists today, but code and keys often stay in use for years.

- **Accounts and transactions** are signed with ECDSA on the secp256k1 curve.
- **Smart contracts** commonly check signatures with `ecrecover`, and a deployed contract is hard to change unless it was built to be upgraded.
- **Validators** sign with BLS signatures on the BLS12-381 curve, which Shor’s algorithm also breaks.

Hashing with Keccak-256 is a different case. Grover’s algorithm weakens hash functions far less than Shor’s weakens elliptic curves.

## Method

The scan uses [pqc\_scanner](https://github.com/Opeyemi01-del/pqc_scanner), an open-source tool that looks for quantum-vulnerable and weak cryptography in source code and key files.

1. Choose four public Ethereum projects, listed below, and scan their main source folders.
2. Record the commit of each project and the version of the scanner, so the scan can be repeated.
3. Scan a local copy of the source code. No live servers or deployed contracts are probed.
4. Check every flagged line by hand, and mark whether it performs an operation or only refers to the algorithm.
5. Report combined figures only, without attributing findings to any project.

Python files are read by their syntax tree. Other languages, including Solidity, are matched line by line against text patterns.

| Project | Folder scanned | Commit |
| --- | --- | --- |
| [openzeppelin-contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) | contracts | db61a2b |
| [ethers.js](https://github.com/ethers-io/ethers.js) | src.ts | 67bf309 |
| [safe-smart-account](https://github.com/safe-fndn/safe-smart-account) | contracts | beb51a4 |
| [account-abstraction](https://github.com/eth-infinitism/account-abstraction) | contracts | 1c6b669 |

The scanner was run at commit c82f043.

## Results

Elliptic-curve signatures account for most findings: 18 of the 21 flagged files referred to ECDSA or related curves. The four projects had 723 files scanned between them.

| Algorithm | Files with a reference | Lines flagged |
| --- | --- | --- |
| ECDSA/ECDH | 18 | 49 |
| RSA | 3 | 5 |
| BLS | 0 | 0 |
| Total | 21 | 54 |

None of the four projects is validator software, where BLS would be expected.

All 54 flagged lines were checked by hand, and each referred to the algorithm flagged. Of these, 28 sign, verify or handle keys, in 18 files. The other 26 are imports, declarations, comments, test labels or checks of an earlier result. The figures include mock and example contracts found in the scanned folders.

The scan found no references to the weak algorithms it checks for: MD5, SHA-1, DES and RC4.

## What developers can do now

- **List where signatures are used.** Include contracts, wallets, backend services and deployment scripts.
- **Avoid fixing one signature scheme in place.** Design contracts and services so the verification method can be replaced.
- **Follow Ethereum’s post-quantum work.** Changing how accounts and validators sign needs protocol changes that one project cannot make alone.

## Limitations

- Text patterns can match names and strings that are not real uses of cryptography.
- Cryptography hidden behind a library call or an unfamiliar name can be missed.
- BLS detection relies on names in the text, does not cover Python files, and misses other pairing-based cryptography such as KZG commitments.
- A count of matching lines is not a measure of how exploitable a project is.
- A few projects cannot represent all Ethereum tooling.

## Sources

- [Preparing Ethereum for quantum computers](https://ethereum.org/roadmap/future-proofing/quantum-resistance/), ethereum.org
- [Ethereum accounts](https://ethereum.org/developers/docs/accounts/), ethereum.org
- [Keys in proof-of-stake Ethereum](https://ethereum.org/developers/docs/consensus-mechanisms/pos/keys/), ethereum.org
- [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final), NIST
- [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final), NIST
