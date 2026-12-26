# Capsicum User Space Tests

This directory holds unit tests for Capsicum capability mode and capability
file descriptors.

## Active Tests in Kest

`Makefile` builds two ATF C test programs by default:

- `bindat_connectat`
- `ioctls_test`

The C++ Google Test suite (`capsicum-test` / `functional`) is retained in-tree
behind `MK_GOOGLETEST` and is not built under Kest's `WITHOUT_GOOGLETEST=yes`
configuration (it also requires `P1003_1B_MQUEUE` / `mqueuefs`).

## Provenance

The C++ `capsicum-test` sources originate from the upstream Capsicum unit tests
by Robert Watson, Jonathan Anderson, and Meredydd Luff, later consolidated in
`google/capsicum-test` and imported into FreeBSD.
