# Secret Fixed-Point Division

Client 0 supplies a numerator and denominator as `secret fix64` shares. The
parties compute the quotient with `/`. The program opens only the quotient
so the CLI can show the result.

Run this command from the repository root to start a one-shot HoneyBadger
session with five local parties.

```sh
stoffel run crates/stoffel-lang/examples/mpc_secret_fixed_division --local \
  --client-input 0=7.5 --client-input 0=-2.5
```

Expect a result close to `-3.0`. The inputs use ordinary decimal values
and are scaled automatically. Division is approximate at the selected fixed-point
precision. Supply a nonzero denominator. The protocol keeps the zero-divisor
indicator secret, and the quotient is meaningless when the denominator is zero.
