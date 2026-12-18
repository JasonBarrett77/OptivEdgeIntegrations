# Scripted collection

For an estate this tool cannot reach directly. The customer runs a PowerShell script on their
own machine; it collects the same PAN-OS responses the live path collects, writes them to
files, and archives them. We ingest the archive.

`Collect-OptivEdgeConfiguration.ps1` is the script, `Collect-OptivEdgeConfiguration.cmd` the
launcher, and `Instructions.txt` the page that ships with them.

## Why it is written the way it is

**Windows PowerShell 5.1**, because that is what ships with Windows 11 - PowerShell 7 is an
optional install and a locked-down estate will not have it. So: no ternaries, no
null-coalescing, no `-SkipCertificateCheck`, no `AesGcm`, no `ImportSubjectPublicKeyInfo`.
It runs unmodified on 7 as well.

**The TLS version is left to Windows.** Measured 2026-09-23 against a Panorama that offers
**TLS 1.3 only**: the usual 5.1 incantation - pinning `SecurityProtocol` to `Tls12 -bor Tls11`
- EXCLUDES 1.3, and every request fails with "Could not create SSL/TLS secure channel". The
script sets `SecurityProtocol = 0` (system default) and falls back to an explicit TLS 1.2/1.3
set only if the handshake is actually refused. That probe sits in `Get-PresentedCertificate`,
at connect time, because a failure there is unambiguous - around a request it could equally be
a certificate the script deliberately refused.

**The certificate is shown before a password is typed**, and then pinned by thumbprint for
every later request. Most management interfaces present something untrusted, so the point is
not to refuse it - it is that accepting an unknown certificate should not happen with a
credential already in flight. Pinning uses `HttpWebRequest.ServerCertificateValidationCallback`,
which is per request, so nothing global is mutated.

**`HttpWebRequest`, not `Invoke-WebRequest`**: a per-request certificate callback, a response
streamed straight to disk (a merged config runs to tens of megabytes), and the device's exact
bytes with no encoding conversion and no byte-order mark.

**A disconnected device is skipped, not attempted.** `show devices all` reports `connected`,
and a device that is not connected answers all seventeen of its commands with "not connected".
Nothing is written to the state file, so a later run collects it if it comes back.

**PAN-OS answers a failed command with HTTP 200 and `status="error"`**, so the HTTP status code
says nothing. `Test-PanSuccess` reads the first 512 bytes of the file rather than loading it.

## The bundle

What comes back is `<folder>.oeb` when the script was generated with a key, and `<folder>.zip`
when it was not. Inside - after decryption, in the first case - is the same tree either way:

```
manifest.json                 schema version, stations, one record per item, ok or not
state.json                    resume state; also the source of the manifest's item records
stations/<host>/station/show_devices_all.xml
stations/<host>/station/show_dg_hierarchy.xml
stations/<host>/appliance/<serial>/show_config_merged.xml
stations/<host>/appliance/<serial>/show_masterkey_properties.xml
stations/<host>/appliance/<serial>/show_pushed_shared_policy.xml
stations/<host>/appliance/<serial>/{show,config}_predefined_*.xml
stations/<host>/appliance/<serial>/vsys/<vsys>/show_pushed_shared_policy_vsys.xml
```

Keyed by station because an appliance is keyed by serial PER STATION - the same device managed
by two Panoramas does not collide.

**`show pushed-shared-policy` is collected per serial, not per HA pair.** The script has no
concept of an appliance group, so it asks every device rather than picking one node. One extra
call per pair, and the bundle stays independent of our topology model: ingest decides which
copy belongs to which group.

**An item that FAILED is in the manifest too, with its reason.** A gap that is described is a
different thing from a gap that is silent.

## Running the tests

Offline, no device, on Windows:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-CollectorTests.ps1
```

From WSL, against the real Windows PowerShell:

```
/mnt/c/WINDOWS/System32/WindowsPowerShell/v1.0/powershell.exe -NoProfile -ExecutionPolicy Bypass \
    -File 'C:\path\to\tests\Invoke-CollectorTests.ps1'
```

The script guards its entry point with `$MyInvocation.InvocationName -eq '.'`, so dot-sourcing
loads the functions without running a mode.

## Generating it for an engagement

`/integrations/collection-script/` (`CollectionScriptView`) takes a client name - suggested
from `ApplicationEnvironment` - and returns a .zip holding the script, the launcher and the
instructions, under an `OptivEdge-Collection/` folder so nothing scatters into a Downloads
directory.

`generator.py` substitutes three tokens in the script - the client name, the date, and the
deployment's public key - and prepends a header to the instructions. Four things it has to get
right, each with a test:

* **The source file stays runnable.** Substitution is by token, not by template engine, so the
  committed `.ps1` is a valid script that the test suite exercises. The script decides whether
  it was generated by testing for `__OPTIVEDGE_*` rather than for an empty string.
* **A quote in the client name is doubled.** `O'Brien Industries` would otherwise close the
  PowerShell string the name sits in, and the customer would get a script that cannot parse.
* **CRLF survives.** Files are read and written as bytes; text mode would rewrite the line
  endings, and a `.cmd` with bare LF misbehaves under cmd.exe.
* **No public key means a plaintext archive, and it is said out loud.** Generating with no key
  leaves `__OPTIVEDGE_PUBLIC_KEY__` in place, which is what the committed script carries and is
  why it runs and tests offline. The page WARNS when it hands out such a script rather than
  refusing: an engagement may agree its own transfer, but nobody should find out afterwards.

## Encryption

The archive leaves the customer's network as a file they email or upload, and it holds every
rule, address object, administrator and authentication profile on the estate. So it is encrypted
to a key only this deployment holds. `envelope.py` is the format; `Protect-BundleArchive` is the
customer end.

* **The primitives are chosen by what .NET Framework has.** Windows PowerShell 5.1 has no
  `AesGcm`, so there is no one-pass AEAD, and no `ImportSubjectPublicKeyInfo`, so the script
  cannot be handed a PEM. What is left and is sound: **AES-256-CBC** for the payload,
  **HMAC-SHA256** over it, **RSA-OAEP-SHA256** to wrap the keys, and the public key delivered as
  raw modulus and exponent, which `RSAParameters` takes directly.
* **One wrapped secret, split in two.** 64 random bytes are wrapped in a single RSA operation;
  the first 32 encrypt and the last 32 authenticate. Separate keys for the two jobs without a
  second asymmetric operation or a KDF the script would also have to implement.
* **Encrypt-then-MAC, and the tag covers the header and the IV as well as the ciphertext.** On
  the writing end the streams are chained - plaintext into AES, AES output into HMAC, HMAC into
  the file - so the header and IV pass through the HMAC unencrypted and are still covered.
  `FlushFinalBlock` CASCADES: flushing the AES stream flushes the HMAC stream beneath it, which
  is what populates the tag. Calling it on both throws.
* **The reader verifies the whole file before it produces one byte of plaintext.** The tag is at
  the end, so `decrypt_to_path` reads the file twice. One pass would be cheaper and would hand a
  zip parser attacker-chosen bytes before the tag was ever checked.
* **The algorithms in the header are checked, not read.** A reader that takes its cipher from the
  file it is opening can be talked into a weaker one. This reader implements one construction and
  refuses anything claiming to be another.
* **The header names the key but not the client.** A bundle nobody can open must still be able to
  say WHICH key it wants, so `key_id` and `script_version` are in the clear. Whose configuration
  it is, is not: the header is the one part an interceptor can read.
* **Keys are retired, never replaced.** A customer may run a script generated in March and send
  the archive in June. `CollectionKey.generate()` retires the active key and keeps it, so old
  bundles still open while new scripts carry the new key.
* **The private key is stored in the clear, and that is a deliberate statement.** It sits in the
  same database as every configuration it would decrypt, already normalized into rows. Encrypting
  it with a secret kept beside it protects nothing. The key is exactly as protected as the
  database file, and the database is the thing to protect.
* **This is confidentiality, not authenticity.** Anyone holding the public key - which is in a
  script the customer has - can produce an envelope this deployment will open. An ingested bundle
  is trusted as far as the person who sent it, the same as the plaintext archive it replaces.
* **Plaintext archives are still accepted.** The plain folder is left on the customer's machine
  on purpose, so a re-zipped plaintext archive is something an operator will sometimes be handed.
  The preview says which arrived.
* **An encrypted ingest costs a third copy on disk.** `zipfile` seeks, so the archive has to
  exist whole before it can be read: Django's upload temp file, the page's held copy, and the
  decrypted plaintext beside it. At the 4 GiB upload ceiling that is a ~12 GiB peak. The
  plaintext is deleted when the bundle closes, on the refusal paths too.

Two implementations have to agree byte for byte, so `envelope.encrypt_to_path` is a Python
reference of what the script does - every edge case is driven through it - and
`tests/fixtures/golden-bundle.oeb`, written by **real PowerShell 5.1.26100.10248**, is what
notices if the two ever drift apart.

## Ingest

`ingest.py` reads a bundle; `flows.ingest_collection_bundle` replays it. The page is the same
Collection Script page that generates the script: choose the archive, read the manifest, then
ingest.

* **The manifest is the contract.** Only items whose status is `ok` are read - a `failed` item's
  file is deleted by the script, and an `error` item's file is a PAN-OS error envelope, which is
  not configuration. A file in a folder the manifest does not name as a station is reported, not
  silently dropped.
* **BOTH SIDES USE BACKSLASHES, WHICH THE ZIP SPECIFICATION FORBIDS.** `Join-Path` puts Windows
  separators in the manifest, and - measured 2026-12-18 against a bundle from a real Panorama -
  `CreateFromDirectory` on .NET Framework writes them into the ENTRY NAMES as well, against
  appendix 4.4.17.1. This was found the first time a real bundle was ingested, after forty-eight
  tests built on fixtures that wrote the compliant separator and passed: every member lookup
  failed, and because the station's two files are read first, the ingest reported two failures
  and quietly did nothing else. Members are now indexed by a normalized name, so either
  separator reads - a customer who re-zips the plain folder by hand produces the compliant one.
  `tests/fixtures/golden-bundle.oeb` is a real `CreateFromDirectory` archive and holds the
  backslashes, so nothing can quietly go back to assuming otherwise.
* **Snapshots are dated when the DEVICE answered**, from the manifest, never from the clock at
  ingest time. Every reader in this package orders on `-collected_at`, so defaulting to now would
  make an old bundle outrank a recent live collection across the whole estate.
* **Order is the design.** The station's two files first, persisted *and* normalized, because
  `persist_show_managed_devices` writes one snapshot and creates no topology at all - every
  Appliance, ApplianceGroup and EnforcementPoint row comes from `normalize_show_managed_devices`.
  Then the per-appliance files, then one pushed-policy copy per owner, then the same tail the live
  collection has: renormalize, rebuild the device-group bindings, rebuild the security-rule search
  vocabulary.
* **One pushed-policy copy per owner.** The script has no concept of an appliance group, so on an
  HA pair it asks both members and the bundle holds two files competing for one row. The active
  member's copy wins, with the peer's as a fallback for the case the script skipped the active
  member as not connected.
* **Scope is not set by an ingest.** The estate is discovered; which enforcement points are in
  scope stays an engagement decision with its own control.
* **The station is created when absent,** from the manifest hostname - never from the folder name,
  which `Get-StationFolderName` has sanitized. A bundle whose serials already belong to a station
  under a different name is refused rather than minting a second copy of one estate.
* **Eighteen source types a bundle cannot carry** are listed in `SOURCE_TYPES_A_BUNDLE_CANNOT_CARRY`
  and shown on the preview, because an assessor needs to know which questions were never put to
  the device at all.

## Not built yet

* **Signing.** Unsigned, so the `.cmd` launcher is what makes it start. Group Policy can set the
  execution policy such that nothing but a signed script runs, and no launcher can work around
  that. This is the remaining field risk: a locked-down estate will refuse to start the script at
  all, and the customer finds out rather than you.
