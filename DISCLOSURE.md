# Disclosure policy

This project runs **defensive conformance tests** against official NIST ACVP vectors (and, where available,
C2SP/Wycheproof vectors) plus cross-library interoperability checks. It does no offensive or exploit work.

* **Negative test cases** (modified ciphertexts, malformed keys, invalid signatures) are run **only privately**.
  Public CI runs positive cases only (`harness/run.py --public`) because Actions logs and artifacts of a
  public repository are world-readable.
* Any result that could be security-relevant (an invalid signature accepted, a wrong shared secret,
  malformed-input acceptance, anything resembling a side channel) is reported **only privately**, via the
  project's GitHub private security advisory or documented security contact, and is not described publicly
  until the project has fixed it or 90 days have passed.
* Missing parameter sets or features are reported publicly as polite feature requests; ordinary
  interoperability or API failures as normal issues, after checking each project's AI-contribution policy.
  Filings are written by an AI agent and say so.
* Results are **test results, not certification**. Nothing here states that a product is "compliant" with
  CNSA 2.0 or approved by anyone.
