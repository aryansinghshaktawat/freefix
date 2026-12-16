# False-positive policy

`freefix/policy.py` implements exactly these rules.

**P1. How a file or line declares itself a test fixture.**
A file is treated as a fixture when it lives under a fixture path such as
`tests/fixtures/`, `test/fixtures/`, `tests/fixture/`, `__fixtures__/` or a
top-level `fixtures/` directory. Inside a test location (`tests/`, `test/`,
`spec/`, `__tests__/`, `test_*.py`, `*_test.py`), a comment containing
`TEST FIXTURE`, `not a real`, or `fake`/`dummy` plus key/token/secret also
declares the line and the next line as fixtures. The same comment marker in a
production path does **not** silence a finding.

**P2. What makes a value a placeholder.**
A value is a placeholder if it is empty, wrapped in `<...>`, `{{...}}` or
`${...}`, is a shell variable reference, or is made only of placeholder words
such as `changeme`, `password`, `username`, `user`, `example`, `sample`,
`dummy`, `fake`, `test`, `your`, `xxx`, `todo` or `replace`. Values such as
`change-me`, `USER:PASSWORD`, `xxx` and `<your-access-key-id>` are therefore
ignored.

**P3. Which env file names are templates, and how they are treated.**
`example.env`, `sample.env`, `template.env`, `env.example`, `.env.example`,
`.env.sample`, `.env.template`, `.env.dist`, `.env.defaults` and names ending
in those template suffixes are templates. They are skipped entirely by the
secret scanners: a template should never contain live credentials, and the
fixture `example.env` must not be reported.

**P4. Entropy.**
Values shorter than 20 characters are never reported by the entropy rule.
The thresholds are 3.5 bits/character for hex, 4.2 for base64 and 4.5 for
other text. A high-entropy value is reported only when its key name looks
sensitive (`secret`, `token`, `password`, `passwd`, `pwd`, `api key`, `access
key`, `private key`, `credential`, `auth`, or a `key` word), and keys
describing public keys, fingerprints, checksums, digests, hashes or revisions
are excluded. Stored password hashes (`$2a$`, `$2b$`, `$2y$`, `$argon2id$`
and similar modular-crypt prefixes) are excluded as well: they are hashes,
not live plaintext credentials. Blind spot: a weak password hash can still
be cracked offline, so a committed hash is worth rotating anyway.

**P5. Files never secret-scanned.**
Lockfiles with integrity hashes (`package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `npm-shrinkwrap.json`, `poetry.lock`, `Pipfile.lock`,
`pdm.lock`, `uv.lock`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`,
`go.sum` and `*.lock`), `*.min.js`, `*.min.css`, source maps and SVGs are
never secret-scanned, as are env templates from P3. A PEM header is only
reported when a matching END line and at least one non-empty key-material
line sit between them, so code that strips or builds the armour strings is
not reported as a committed private key.

**P6. Which files count as production for the debug detector.**
For Python debug flags, anything is production unless its path has a
test/fixture/example/docs/demo segment, or its filename stem contains a word
such as `dev`, `development`, `local`, `test`, `example`, `sample`, `demo`,
`mock`, `stub`, `fake`, `playground` or `scratch`. So
`config/production.py` is production, while `config/dev.py`,
`settings/local.py` and `tests/test_app.py` are not.

**P7. What makes a `.env` value real-looking.**
A `.env` value is worth reporting when it is not a placeholder and is at
least 8 characters long and either (a) contains a URL with a username and a
non-placeholder password of at least 8 characters, or (b) is under a
credential-shaped key such as `*SECRET*`, `*PASSWORD*`, `*TOKEN*`, `*KEY*`,
`DATABASE_URL`, `*URL*`, `*DSN*`, `*CREDENTIAL*`, `*AUTH*` and is not a single
repeated character. This flags the fixture `.env` database URL and secret key
but not `APP_ENV=production`.

**P8. AWS documented example keys.**
Yes, AWS's documented example values are allowlisted. Values ending in
`EXAMPLE` or `EXAMPLEKEY`, including the documented `AKIAIOSFODNN7EXAMPLE`
and `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`, are not reported.

**P9. Deliberately public buckets.**
A bucket tagged as intentionally public (for example `purpose:
public-website`, `visibility: public`, or `public: true`) is still reported,
but at low severity (`exposure = 1`, with a note saying it is tagged
intentionally public for review). It remains visible so someone confirms that
no sensitive objects share the bucket; the suggested fix and CloudFront
guidance are still shown.
