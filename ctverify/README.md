# [`ctverify`] driver

[`ctverify`] runs [BINSEC] on the RSA driver for `aarch64-unknown-linux-gnu`,
`riscv32imac-unknown-none-elf`, `thumbv7em-none-eabihf`, and
`x86_64-unknown-linux-gnu`.
The generated driver uses the repository's workspace dependency settings.

All four targets share eight checks. Thumb and x86-64 also run the three
`raw_rsa` checks. On AArch64 Linux and RV32, those checks use instructions
that BINSEC 0.11.3 cannot interpret.

Follow the [installation instructions] and run this from the repository root.

```sh
cargo ctverify run --timeout 120 --jobs 4 \
    --checks control-flow,memory-access,dividend,divisor
```

[BINSEC]: https://binsec.github.io/
[`ctverify`]: https://github.com/RustCrypto/ctverify
[installation instructions]: https://github.com/RustCrypto/ctverify#usage
