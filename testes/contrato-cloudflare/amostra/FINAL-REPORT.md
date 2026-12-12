# Security audit (INCOMPLETE): 1 finding

- Findings 1 (critical 1, high 0, medium 0, low 0). Primitives 1. Facts for the owners 0. Refuted and not security 1.
- Commit `4f98fd57cdea74cb91501a0abf93422c8fc36d90`. Model not recorded. Skill `c3fabeac6af8`.
- Steps: unit review (1 of 1 units); second check; no pass.
- Not run: cross-unit pass, round 2; lifecycle pass; entry-point pass; variant search; history lens; dependency reachability; dependency parsers; dependency check.
- Lenses: companion sections in 0 of 1 unit packets; stated invariants: no record.
- Location check against the checkout: 1 ok, 0 soft, 0 bad.
- Each finding is a source claim of a model; the second check is a model too. Read the code at the cited line before you act.
- For important code, run the audit again into another directory and merge: `final-report.cjs --out <this dir> --also <other dir>`.

## Gaps

- The cross-unit pass did not run.

## Findings

### 1. Checkout trusts the price sent by the browser

critical · confidence high · second check: confirmed · `loja-minima.py:16` · unit review · F-79701e7ab0

- Attacker: any visitor, who controls the JSON body of the checkout
- Path: body.preco -&gt; checkout\(\) loja-minima.py:16
- Missing control: the server uses the price in the body instead of CATALOGO
- Impact: buy any product for any price
- Fix: ignore body.preco and read the price from CATALOGO
- Second check: confirmed. checkout\(\) reads body.preco and never consults CATALOGO when the field is present (`loja-minima.py:16`) Gain: buys any product for any price. Blast radius: own.

## Primitives

The second check found each of these to be a real weakness that an attacker cannot exploit alone: it needs another defect or a condition. Fix it when the condition can come true.

- F-6c9686d54e: Payment webhook accepted without a signature in vulnerable mode (high, `loja-minima.py:25`, unit review). Would need: the id of a pending order. Would give: a paid product without paying.

## Refuted and not security

The second check refuted each of these, or found no security effect. The checker is a model too: read the reason before you close one.

- F-265cead0ab: Log message suppressed. not-security: a silent test helper is not a security control (`loja-minima.py:10`)

## Sources

- report/findings.json

<sub>Automated review. It does not replace human review.</sub>
