# The solo approver
Moved from README.md of 47dc614 unchanged; the README links here.

## The solo approver

In the solo profile the approver is an attested hardware FIDO2 security key with a PIN: `key_class` A, `packed` attestation from
the MIP-SOLO-1 allow list, at least two keys enrolled. A credential that is backup eligible (BE = 1, a passkey synced by a
password manager or a phone) does not approve (MIP-SOLO-3); the phone hybrid path is therefore not supported in the solo profile,
and the code measures the BE bit, not the transport. The software authenticator stays a test and self-test tool, `key_class` B.
A hardware key and its PIN do not create two independent persons: what the solo substitute does is shut out the cloud recovery
path of a synced credential, and the `substitutes` field of the receipt's `solo` descriptor shows which substitute was used.
NIST SP 800-63B-4 (2.3.2) says that "syncable authenticators SHALL NOT be used at AAL3." The solo profile reads that property from
the BE bit of the credential; it makes no claim of an authentication assurance level.

Two approvals are not two persons, in the team profile as in the solo one. The `m_of_n` of the mandate counts approving
credentials: with `m` 2 the issuer wants the assertions of two credentials of the mandate's `credentials` list, and both can belong
to one person. An entry has the credential's id, its public key, `key_class`, `aaguid`, its attestation, `role` and the time of its
registration; no field of the mandate, the Permit or the receipt says whose it is, and nothing measures it. A statement that two
persons approved needs the mapping of each credential to a person, which is evidence of the deployment, kept and shown beside the
receipt.

The solo profile is one person with two keys. NIST SP 800-53 Rev. 5 (the OSCAL catalog, version 5.2.0) names dual authorization in CM-5(4) ("Enforce dual authorization for implementing changes to" the components it names) and in AC-3(2), whose discussion says: "Dual authorization mechanisms require the approval of two authorized individuals to execute." One approving person is not two individuals. In the catalog's LOW, MODERATE and HIGH baseline profiles CM-5(4) and AC-3(2) are in none, and CM-3(1) and AU-10 are only in HIGH; CM-3(1)(d) says "Prohibit changes to the system until designated approvals are received" and AU-10 "Provide irrefutable evidence that an individual (or process acting on behalf of an individual) has performed" the actions it names. These are the catalog's words and its baseline memberships, not a compliance statement. NIST SP 800-204D (5.1.2) says that developers with merge approval permissions "cannot approve their own merges."; OSPS-QA-07.01 of the OpenSSF Baseline (version 2026-08-28) says that a project's version control system "MUST require at least one non-author human approval of the changes before merging."; and the Code-Review check of OpenSSF Scorecard says: "Review by bots, including bots powered by artificial intelligence / machine learning (AI/ML), do not count as code review." Anthropic's SLEIGHT-Bench: Finding Blind Spots in AI Monitors (2026-05-19) says: "LLM monitoring is one layer in a broader defense-in-depth approach to AI safety alongside other interventions like egress boundaries, hardware security and other security measures" (alignment.anthropic.com/2026/sleight-bench); in the solo profile the hardware layer of an approval is the approver's security key.

- `bin/riftseal-approver.js enroll` serves the enrollment page. The creation options come from the server: the configured RP ID, a
  server-held challenge, `excludeCredentials` with the keys already enrolled, a discoverable credential, user verification
  required, a cross-platform authenticator, `direct` attestation, ES256 only. The server checks the response (the challenge, the
  origin, the RP ID hash, the UP, UV and AT flags) and the attestation (`packed`, x5c, the FIDO MDS3 root, the AAGUID, a hardware
  key), and appends the key to the credentials file the provision sign step reads. The mandate is re-signed with
  `riftseal-provision run`.
- `bin/riftseal-approver.js serve` serves the approval page and, for the agent, a loopback API with mutual TLS. The agent puts down
  only the binding; the service renders it itself through the owner-pinned translator and shows the sentence, the details and the
  display_digest. One touch per key; the service asks the issuer for a fresh nonce, builds the assertion record, checks it, and
  hands the records to the agent once. A nonce is used once, a request is handed over once, an expired request disappears.
- A binary or multipart http-api body is approved whole or not at all (audit-3). The core names every field outside the rendered
  ones (`binary` and `rendered_sha256`; `multipart`, and `name`, `data` and `rendered_sha256` in each part) unrendered, whatever
  translator renders the body, so the render is not approvable: `approverRequest` refuses it with `E_NOT_APPROVABLE`, the issuer
  with `E_NO_TRANSLATOR`, and the display_digest covers the unrendered list. Measured: with the pinned schemas a body with `role`
  and `delete_all` beside one part was approvable before and is refused now. The approver service and the GitHub path runtime pass no
  operation schemas, so on their path every http-api binding was already unrendered (`no operation schema`); there the agent
  API answered 422 `E_NOT_APPROVABLE` before the change too.
- The render of the newest translators (render-hardening-1, MIP 1.2at U-215, MIP-XLT-16). The file diff version 2, the git
  version 3 and the SQL version 2 show every bidi, invisible and control code point (Cc, Cf, Zl, Zp, Default_Ignorable_Code_Point
  and Bidi_Control of Unicode 16.0, a fixed list) as `<U+XXXX>` in place, a literal `<U+` as `<U+003C>U+`, and count the bidi and
  invisible ones in the first line (`bidi and invisible characters: N in M lines, files: ...`); they are F1, so such a binding
  gets only a human approval, no automatic Permit. Measured on HEAD: 14 of the 33 corpus code points (U+034F, the Hangul fillers,
  the variation selectors, the tags) went raw into the file diff's content lines and the git render, and all 33 went raw into the
  hunk header, which was not escaped at all, a newline in it drawing a line of its own. The file diff head lines also name the diff size (large over 2000 lines or 262144 bytes), each
  opaque file (a line over 1000 characters, a `.min.js`, `.min.css` or `.map` name, a lock file, a `vendor/`, `node_modules/` or
  `third_party/` path), each Git LFS pointer (its text is shown, the object is not read: the approval covers the pointer) and a
  test pairing block (not normative); no line is left out. A pointer names its object by the SHA-256 of its `oid sha256:` line
  (the pointer format of the Git LFS specification, `docs/spec.md`), so the approval binds the object only through that hash, and
  the head line says that the translator does not read the object (render-hardening-1 (2)). The hunk header context is escaped and labelled `context:`; a header
  outside the `@@` form, a line without its marker and a field the version does not render are unrendered. Homoglyphs are not
  handled. The http-api translator version 2 (semakor-1, MIP 1.2at U-218, MIP-XLT-17) escapes and counts the same way; it is F2,
  and a render that counts a bidi or invisible character is F1, so an http-api binding with U+202E in its body gets only a human
  approval, no automatic Permit (the render.v1 case `http-api-2-control-chars`); a body without one keeps F2 and its automatic
  Permit (`http-api-2-f2-full`, `http-api-2-c0-only`). The version 1 still renders such a body F2 with an automatic Permit (the
  render.v1 case `http-api-control-chars`), and a deployment whose mandate pins only the version 1 keeps that; the sign step signs
  the version 2. The older versions stay byte for byte for the render.v1 vectors; the sign step signs the new translator digests
  with the next `mandate_version`.
- The sealer matches a recorded HTTP frame to the binding's `action_digest` (host, port, method, path, the decoded query
  without the transform's secret and time fields, content-type, body); a frame that differs is not SEALED (`MIP-WIRE-3`). Every
  binding of the request form is sealed from its recorded frame: a seal request with such a binding and no frame for it
  (`frames: []` among them) is `E_SEAL_REJECTED` (`MIP-WIRE-3`, semakor-1, MIP 1.2at U-218) before any other check and before the
  seal, also with `requested_decision: auto`; a seal request of diff bindings only carries no frame. Measured before the change:
  the SealRequest vector's valid case sealed an HTTP binding with `frames: []`, with no frame to match.
  Measured on HEAD: a frame with another body, path, host, method, query or content-type was SEALED. The DB adapter and the SQL
  translator compute one SQL `action_digest` ([kind, material]; the adapter wrapped the material's encoding in a byte string, so
  no DB binding matched its material), and the SQL translator version 2 renders the DB material whole.
- The sign step writes the policy, the mandate and its history as one recoverable change: an interrupted sign is rolled back at
  the next sign (the mandate signed before stays valid; the serve's preflight names the open sign until then), and the next
  `mandate_version` is the signed one's plus one, chained to its history. Measured on HEAD: a re-sign cut short after the policy
  signed version 1 again at the next sign, with a second history root.
- A keys or credentials step run again after an interruption does not overwrite the owner key file or the authenticator state
  file it finds (`E_OWNER_KEY_EXISTS`, `E_AUTHENTICATOR_EXISTS`, the step stops, the file keeps its bytes): move the file away
  for the step to write a new one, or name another path; a key already in use is changed with `owner-key rotate` (MIP 1.2at
  U-200), not with the keys step (U-216). Measured on HEAD: the rerun wrote a new key over the file.
- The origin is `https://approve.riftseal.invalid:PORT` (PORT 8444 by default), the RP ID `approve.riftseal.invalid`. The
  `.invalid` name is reserved (RFC 2606) and never resolves in DNS: the hosts file points it at 127.0.0.1 and ::1, and the page
  has a self-signed leaf certificate for that name, not a CA. The service refuses to start (exit 2) unless the origin is https,
  its host is the RP ID and its port is the service's own; a port in use is an error, never another port.
- `riftseal-provision approver` (also part of `run`, before `env`) measures and prepares the service, every part idempotent and
  measured first: the hosts entry (the hosts file and a real lookup, a difference between them named), the page certificate (a
  self-signed P-256 leaf for the RP ID, 398 days, CA:false, at `.coderifts/keys/approver-tls.cert.pem` with its 0600 key; a valid
  one is kept, an expired or wrong-name one replaced with the reason), the browser trust, the service's client certificate for the
  issuer (from the deployment CA, SPIFFE ID `spiffe://riftseal.com/workload/approver`, both files 0600; `POST /v1/approval` asks
  for nothing more, and the Permit request stays the agent's), and then the approver variables in the env file (port 8444 and the
  agent port 8445 by default; a port in use is `E_ENV` with the process that listens on it). It never raises its privileges: the
  two steps that need the operator are printed as one command each, and the step waits for Enter and measures again afterwards
  (on a terminal; without one, stdin not a TTY, it says that it did not wait and stands on its one measurement). These two
  commands are the measured friction of a solo install:
  - the hosts entry (needs sudo; it appends only a line that is missing; the step waits for Enter and measures again):
    ```
    grep -qxF '127.0.0.1 approve.riftseal.invalid' /etc/hosts || echo '127.0.0.1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null; grep -qxF '::1 approve.riftseal.invalid' /etc/hosts || echo '::1 approve.riftseal.invalid' | sudo tee -a /etc/hosts >/dev/null
    ```
  - the trust of the page certificate, printed only when the first measurement is not "verified". On macOS, into the user's
    login keychain, no sudo, macOS asks for the user password:
    ```
    security add-trusted-cert -r trustRoot -p ssl -k "$HOME/Library/Keychains/login.keychain-db" '<base>/.coderifts/keys/approver-tls.cert.pem'
    ```
    The trust setting has no host-name restriction (`-s`): the certificate is CA:false and its only SAN is
    `approve.riftseal.invalid`, so the trust does not reach another name, and Chrome does not take a host-name-restricted trust
    setting (measured 2026-11-21: Safari opened the page with the `-s` setting, Chrome answered `net::ERR_CERT_AUTHORITY_INVALID`
    until the setting had no restriction; Chromium's `net/cert/internal/trust_store_mac.cc` skips a trust setting that carries
    `kSecTrustSettingsPolicyString`). `security verify-cert -c <cert> -p ssl -s approve.riftseal.invalid` passes with the
    restricted setting too, so the step also reads the user trust setting of the certificate (`security trust-settings-export`,
    the entry under the certificate's SHA-1). A restricted one is "verified for Safari, restricted by host name: Chrome does not
    take this setting", with `security remove-trusted-cert '<cert>' && security add-trusted-cert …` (the same command as above),
    and the preflight fails on it. Whether Chrome itself accepts the page is measured only in the browser.
    On Linux, into the NSS database of Chromium and Chrome (Firefox keeps its own certificate store, not covered by this command;
    measured with `certutil -L -n`). The step measures which database exists: an existing `$HOME/.pki/nssdb`, else
    `$HOME/.local/share/pki/nssdb`. Chromium's
    [Linux Cert Management](https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md) says: "Since M146,
    Chromium defaults to $HOME/.local/share/pki/nssdb for the NSS Shared DB." and "If you still have an existing $HOME/.pki/nssdb
    database, Chromium will use that instead." With the newer default the command is:
    ```
    certutil -d sql:$HOME/.local/share/pki/nssdb -A -t "P,," -n approve.riftseal.invalid -i '<base>/.coderifts/keys/approver-tls.cert.pem'
    ```
    (with `$HOME/.pki/nssdb` when that one exists; when neither exists yet, start Chromium or Chrome once to create it).
    On Windows the trust step is not measured. A trust that is not established does not stop the provisioning; the preflight's
    approver line states the measurement and fails on a certificate the OS measurably does not trust.
  The step ends with the start command (`riftseal-approver serve --env runtime/riftseal.env`), the commands that open the page
  (macOS `open -a "Google Chrome" https://approve.riftseal.invalid:8444` and `open -a Safari https://approve.riftseal.invalid:8444`,
  Linux `xdg-open https://approve.riftseal.invalid:8444`; a `.invalid` name typed by hand into the address bar may be taken as a
  search, measured in Chrome), and the way in for the hardware keys:
  `riftseal-approver enroll`, then `riftseal-provision run --credentials <file>`, which signs the mandate again when the credentials
  file is not the one signed before (the next `mandate_version`; also when the path scope or the pinned translators changed, see
  the path scope in [install.md](install.md#install-a-github-path-solo-deployment)). Until two hardware keys are in the signed mandate,
  `riftseal-provision status` says that the solo approver is still the software authenticator, not a hardware key.
- The operator's inputs and the environment file have two names for the same value. The operator gives `RIFTSEAL_<NAME>` (an
  environment variable, else the question; `riftseal-provision` without arguments lists them): the GitHub names
  (`RIFTSEAL_GITHUB_*`), `RIFTSEAL_ISSUER_LISTEN`, `RIFTSEAL_APPROVAL_ORIGIN`, `RIFTSEAL_RP_ID`, `RIFTSEAL_WORKLOAD_ID` and
  `RIFTSEAL_APPROVER_AGENT_PORT`. The environment file carries the last four as `RIFTSEAL_RUNTIME_APPROVAL_ORIGIN`,
  `RIFTSEAL_RUNTIME_RP_ID`, `RIFTSEAL_RUNTIME_WORKLOAD_ID` and `RIFTSEAL_RUNTIME_APPROVER_AGENT_PORT`, the names the runtime and the
  approver service read. A runtime name in the operator's environment (for example exported by hand from the environment file) is
  `E_OPERATOR_INPUT` naming the operator's name, never taken silently. The env step writes the file again when one of its inputs
  changed: every value it writes, the two header markers, and the sha256 of the files it names or the runtime reads by their fixed
  names (the four approver files, the issuer endpoint certificate and client CA, the mandate, the store re-attestation, the
  approver credentials and MDS files). It names the changed inputs, never their values, and adopts the file when nothing changed.
- The environment file is data, never sourced (audit-3). `riftseal-github preflight` and `serve`, `riftseal-approver serve` and
  `enroll`, and `riftseal-selftest` read it with `--env <file>` by a strict grammar: a line is empty, a `#` comment or
  `KEY=value`, the key of `A-Z`, `0-9` and `_`, the value of `A-Za-z0-9._:/@%+,=-` only, not beginning with `=` (zsh expands
  `KEY==ls` to `/bin/ls`) and at most 64 KiB, so a shell that reads the file after
  all (the old first line of the file said to source it) finds no character it gives a meaning. The env step refuses such a value
  before it writes, and a line of a file edited by hand that does not follow the grammar is `E_ENV` with its line number, without
  the value. Measured: a value with `$(...)`, `;`, `|` or a backtick was read as a value before and is `E_ENV` now. An IPv6
  webhook listen address (`[::1]:8443`) and a public URL with a query (`?`, `&`) cannot be written into the file: the env step
  refuses them with `E_ENV` naming the variable, and the way is an IPv4 or DNS listen address and a public URL without a query.
- An agent enrolls from an invitation (audit-3). `riftseal-provision agent invite --spiffe <id> --out <file>` makes a P-256
  invitation key whose private key stays next to the deployment CA key; the invitation file (no secret) goes to the agent machine.
  `riftseal-agent enroll --dir <dir> --invite <file>` writes the agent key and the request and prints the six-digit pairing
  code; the request carries the code sealed to the invitation key, so the request file is no offline oracle of the code (before,
  the code was the key of a MAC the request carried: the full code space took seconds). `riftseal-provision agent approve` checks
  the code online: three failed pairings or one hour, then the invitation is refused for good (`E_PAIRING_CODE`). Both commands
  print the invitation key fingerprint; compare them, since an invitation swapped on the way to the agent is the one swap the code
  does not catch. A request of the old format is `E_ENROLL_REQUEST`: enroll again from an invitation.
- The issuer checks every assertion with the same function as the service and the approver tool: the challenge, the origin, the
  RP ID hash, the UP and UV bits, the BE bit in the solo profile, `crossOrigin` false and no `topOrigin`, and the sign count: it
  keeps the last one per credential (`sign-counts.json` next to the store) and accepts only a greater one, unless the
  authenticator keeps no counter (0 and 0).
- `npm run test:e2e` runs the enrollment and the approval in Chromium with the CDP WebAuthn virtual authenticator (Playwright; the
  browser download is not part of `npm test`). It does not prove a real hardware key, Safari or Firefox, or that a person read
  the display.

Install list for the self-test and the GitHub path service:

- The check App installation: Checks read and write, Contents read-only, Metadata read-only, Pull requests read-only and Merge
  queues read-only, with the `pull_request`, `merge_group` and `push` events. GitHub delivers `merge_group` only to an App with
  Merge queues read access (measured 2026-11-20: without it the queue built the group and no event arrived); the preflight and
  `riftseal-provision apps` name a missing permission with the App's slug, its settings path and the acceptance on the
  installation.
- The App event subscriptions (App settings, Subscribe to events): the check App `merge_group`, `pull_request` and `push`
  (`merge_queue_entry` is not `merge_group`: with only that one GitHub delivered no merge group event, measured 2026-11-20); the
  inventory App `branch_protection_rule` and `repository_ruleset`. The preflight and `riftseal-provision apps` read them from the
  installation and name a missing one with the App's slug and the settings path.
- The agent's GitHub access (agent-auth-3, Peter's decision D6 b, MIP 1.2as U-195): the agent holds no GitHub credential of its
  own. For each request it gets a one-hour installation token of the executor PR App (below) from the GitHub path runtime over mTLS
  (its client certificate; the runtime issues it only to a workload of the mandate's `scope.workloads`, narrowed to the work
  repository), and it pushes the tree and opens the PR with it; the App's private key stays on the deployment's machine. On one
  machine the path is the same; there is no account token any more (`RIFTSEAL_SELFTEST_GITHUB_TOKEN` is gone, by the code).
  OWASP's ASI10 (Top 10 for Agentic Applications 2026, Rogue Agents) says: "Keys must never be directly available to agents; instead, orchestrators should mediate signing operations so that a compromised agent cannot simply exfiltrate or misuse long-lived keys."
  The agent holds its own client key for mutual TLS and no key of the issuer, the executor, the approvers or the Apps: the
  executor signs the activation evidence, and the App keys stay on the deployment's machine.
  The self-test counts another App's required check as GitHub does (success, skipped or neutral), and the required `riftseal`
  check, run by your deployment, only on success (MIP-GIT-16).
- `riftseal-agent request --agent-dir <dir> --tree <dir> [--message <text>] [--branch <name>]`: the agent's own command. The
  agent directory holds its key, its certificate, the issuer CA and `agent.json` (the issuer address, the work repository and its
  ref, and `github_api`, the GitHub API the agent pushes to: `https://api.github.com` with the system CAs, as the provisioning
  writes it; the address comes from that configuration, never from an environment variable; `riftseal-provision agent approve`
  writes it, `riftseal-provision agent config --out <dir>` writes it for an agent approved earlier). The tree is the directory's full content without `.git` (its files, executable bits and symlinks); its tree_sha256
  is computed locally with the code of the self-test canary. The command reads the deployment over mTLS (the work repository and
  ref must be the ones `agent.json` names), takes a PR token, reads the protected ref's head, pushes the missing blobs and the
  tree, seals the package, puts the approval request down at the approver service and waits for the approvers, requests the
  Permit, has the executor publish the Permit and sign its activation evidence (the agent holds no executor key; the executor signs
  it only for the parent and the tree of the Permit's own binding, reading the tree through the check App), and creates the
  commit with the four trailers (`CodeRifts-Permit`, `CodeRifts-Package`, `CodeRifts-Permit-Digest`, `Permit-Proof`), the branch
  and the PR. It does not enqueue and does not merge. It prints the PR URL, the jti and the end of the activation window; the
  token stays in the process (never printed, never written) and is revoked at the end of the run, after the PR and on every
  failure (`DELETE /installation/token`); a revocation that fails is said in the output, the exit code stays the run's. Exit 0 the PR is open, 1 a refusal or a failure (named), 2 usage
  or an unreadable agent directory, 130 / 143 on SIGINT / SIGTERM (the tokens revoked first, then the line "request: interrupted
  (<signal>); tokens revoked"). The executor hands a token out only when GitHub's answer names exactly the work repository with
  `repository_selection` `selected`, otherwise it revokes it. The self-test runs it as a child process with the agent directory only, then enqueues,
  waits, verifies, replays and cleans up with the PR App's token in its own process.
- The executor PR App (MIP 1.2as U-194, U-195, MIP-GIT-8, MIP-GIT-15): the App whose installation tokens the agent pushes and opens
  the PR with, so the agent acts under the deployment's own identity rather than an account's; optional in the configuration,
  but without it no agent PR can be opened. Exactly Contents read and write, Pull requests read and
  write, Checks read-only, Commit statuses read-only and Metadata read-only, no webhook events; installed on the work repository only (not on the Permit repository); never a
  bypass actor of a ruleset; its private key at `.coderifts/keys/github-app-pr.pem` (0600) on the deployment's machine; its IDs in
  `RIFTSEAL_GITHUB_PR_APP_ID` and `RIFTSEAL_GITHUB_PR_INSTALLATION_ID` (both or neither). `riftseal-provision apps` adopts it when
  the IDs are given and otherwise prints what to create; the preflight measures its permissions, its repositories and, on its
  ninth line (`pr-app`), that it is no bypass actor. It is one of the deployment's own Apps, so it is not a writer outside the
  executor. The self-test takes a one-hour installation token from it for its own calls (the enqueue, the waits, the replay, the
  cleanup), the reads of its PR's check runs and commit statuses included, on a private work repository too (measured on the mock's private repository); a read the
  token is refused (401, 403, 404) is a FAIL with the status and the endpoint, not a wait. Measured live on 2026-11-22
  (`coderifts/demo`, `docs/reports/live-measurements.md`): GitHub names the App as the PR's author (`app/<slug>`), as the author
  of the PR head commit and of the merge commit (`<slug>[bot]`; the merge commit's committer is `GitHub`) and as the merger; the
  owner's login is on none of them; `enqueuePullRequest` passes with its installation token; the preflight's nine lines passed (the tenth, owner-key, came later: hygiene-1).
  `riftseal-provision writers` needs the owner's own token for the repositories of another App's `selected` installation: the gh
  CLI token (an OAuth app token) is refused there, and a personal access token (classic) with only the `read:org` scope passed
  (measured; the GitHub documentation names no scope for it). With the inventory unchanged a later run adopts the signed baseline
  and asks for no token.
- The owner signing key off the machine (MIP-DIV-21, hygiene-1): the preflight's tenth line (`owner-key`) fails while the file the
  keys step wrote is on this machine, and until `riftseal-provision owner-key removed` has measured that it is gone and recorded it
  in the journal (the path, the fingerprint and the time, never the key). `riftseal-provision status` names the same. serve and the
  self-test do not depend on it; a later step that signs needs the key back at its path, and the line fails meanwhile. The writers
  step is in the step order before sign (`keys, apps, writers, sign, store, approver, env`): sign needs the signed writer baseline.
- The mandate history under the pin (ci-hang-1): when the sign step signs the mandate again (other credentials, another path scope,
  another translator digest), the new history element chains to the current one and the current one is archived, as the owner key
  rotation does, so the history stays one chain after an owner key change too (before, a sign after `owner-key rotate` started the
  history again and the next receipt did not verify: `E_MANDATE_NOT_CURRENT`). The preflight's twelfth line (`mandate-history`)
  judges the runtime directory's owner chain as the verifier judges a receipt bundle's (the history bound to the key change chain,
  the mandate current now) and names the reason when it is not.
- The writer count at consumption (MIP-GIT-23, U-194): a writer outside the executor that appears after the Permit was issued is
  counted again when the merge group is consumed. In `observe` the consuming check refuses the consumption by name
  (`E_INVENTORY_WRITERS`); with an attesting store the consumption goes on and the receipt keeps `ENFORCE_ACTIVE`; either way the
  receipt carries `INVENTORY_CLEAN` only when the count is 0 (an unread count is not 0). The count is in the receipt's
  `writers_outside_executor_at_consumption` field (since 1.2as U-198), in the runtime log and in the check run summary.
- `RIFTSEAL_GITHUB_OBSERVE_POLL_S` (default `15`) and `RIFTSEAL_GITHUB_OBSERVE_WINDOW_S` (default `1800`), in seconds, in the
  service environment. The merge queue merges after every required check, after the response of the required check, run by your deployment, so one readback of
  the protected ref is not a verdict (MIP 1.2as U-190). The service records COMMITTED only for an observed transition: the `push`
  event on the protected ref, the `merge_group` `destroyed` event with reason `merged`, or a conditional poll of the ref (ETag,
  every `POLL_S` seconds). A group destroyed for any other reason is REJECTED; nothing observed within `WINDOW_S` seconds of the
  activation is RECONCILING, never REJECTED. Pending observations are kept in `observations.json` in the store directory, and a
  restarted `serve` resumes them with the rest of their window; the store's ATTEMPTED and COMMITTED records decide what goes on,
  the file only carries the receipt ingredients. A merge result tree that GitHub answered transiently (no answer, 404, 408, 429,
  5xx) leaves the record ATTEMPTED with no check run (audit-2); that state is not the process's memory (audit-3): an ATTEMPTED
  record without an observation and without a `riftseal` check run on the group head is read again by the next run for the head,
  the poll of a restarted `serve` included. Measured on a new instance of the required check, run by your deployment, over the same store: the first poll reads the tree
  again (before, it read nothing and the record stayed ATTEMPTED for good), goes the normal way when the tree reads, and is
  REJECTED `other` without a failure report or a revocation when it is still unread after the Permit's window. At its start
  `serve` reads the work repository's id with the check App and refuses to start (`E_ENV`) when the read fails or the id is not
  `RIFTSEAL_GITHUB_REPOSITORY_ID`; a push is the work repository's only by its full name and that id. A COMMITTED record without its receipt goes on at the receipt, also after a crash
  between the store's commit and the file's write; while a receipt directory cannot be read (it may hold that receipt), such a
  record is not resumed and the log names it with that directory. A receipt that fails to write after COMMITTED stays `receipt_pending`, with one `merge_receipt_failed` alert per record in `runtime/store/alerts.jsonl` (its mark is in `receipt-alerts.json` in the store directory, apart from `observations.json`, and the alert goes out after the mark is written; an `observations.json` that cannot be written stops neither the receipt nor the alert, and is written again at the next poll): a transient failure is retried on the next poll, then after a growing wait, at most eight times; a named refusal (an `E_` code, or a publication answered with a 4xx that does not change on its own) is not retried, and the entry stops as `receipt_stopped` (or `ref_stopped`), named in the log; a restart tries a stopped entry once more; a receipt whose own verifier verdict is not exit 0 is not published: the entry stops
  as `receipt_invalid` and the receipt directory stays. The `receipt_seq` and the chain head come from `receipt-chain.json` in the
  store directory (a receipt directory that does not continue it stops the receipts, `E_RECEIPT_DIR_DAMAGED`); while the file
  is missing (an older deployment), they come from the receipt directory. The consuming check activates only when its check run
  was created (HTTP 201): a 4xx answer is REJECTED, any other RECONCILING, and a failed creation does not give the Permit back (it
  was used at the activation). The writer epoch steps only after the service's listen succeeds.
- The state files outlive a power cut and a stop (MIP 1.2at U-216, audit-6). Every file a decision rests on (the store's two
  files, `issued-permits.json`, `epochs.json`, `receipt-chain.json`, the receipt directory and its index, the sign counts, the
  observations, the provisioning journal and every file the provisioning writes) is written to a temporary file, fsynced, renamed,
  and its directory fsynced. The store writes its two files as one write around a commit record (`store-commit.json`): a stop
  between the two renames is finished at the next start; before, it left a store that `serve` could not open (`E_STORE_ROLLBACK`,
  or `E_STORE_FILES` at the store's first write). `issued-permits.json` is chained and signed with the issuer key: an entry changed
  or removed without that key (a revocation, an activated bit) stops `serve` by name (`E_EPOCH_FILE`), and so does a book
  written before this release (unsigned). With `serve` stopped, the owner signs such a book once with
  `riftseal-provision book sign --runtime <dir>`: every entry is kept as it is (its revocation and its activated bit included),
  chained and signed with the issuer key, and the unsigned file stays as `issued-permits.json.book.v1`; a book signed already is
  left as it is, and the step refuses to run while a `serve` runs on the store (`E_LEASE_HELD`). The step and `serve` both hold
  `serve.pid` in the store directory for their whole run: each creates it exclusively with its process id (`serve` at its start,
  before it loads the book) and removes it at its end, and a start that finds a living process there stops (`E_LEASE_HELD`,
  nothing written), so a `serve` started while the step signs stops too. A `serve.pid` left by a process that is gone (an
  interrupted step or start) is taken over by the next `serve` or step, by one of them only. The book also keeps the retry count per
  task (`retry_limit`, a count that never goes down) and the interactive pattern use, so a restart, also one after the Permit's
  window, gives no new try. A Permit that is never activated holds its domain's lease until its `not_after` plus the 30 s leeway,
  not longer, and a lease waits in its domain's queue at most the policy's `lease_queue_max` seconds after the veto window: one not
  served by then leaves the queue and its package is refused (`E_PRECONDITION_FAILED`, reseal). The merge
  pairing of a `cas_conflict` release reads every compare page (a compare not read whole keeps the binding held), and the poll
  names an open PR list still full after 10 pages of 100 in the log (`E_POLL`); the preflight's count over that list fails then
  instead of counting part of it.
- The webhook is the primary event source, a poll the fallback (MIP 1.2as U-189; measured 2026-11-21: the tunnel process had
  stopped, every delivery got 530 for hours, and nothing noticed). `RIFTSEAL_GITHUB_POLL_S` (default `300`, at least `60`): the
  service lists the open PRs of the protected branch and the merge queue's group branches (`gh-readonly-queue/<branch>/`) with the
  check App's token, conditionally (a 304 costs nothing), and runs the required check, run by your deployment, on every head that carries no `riftseal` check
  run of the check App, the same check a delivery would run, once per head; a request that fails makes no check run (`E_POLL` in the
  runtime log, the next tick retries). A tick costs two requests when nothing changed (both 304), plus one check-run lookup per
  new head. On an existing repository the first poll looks at every pull request open against the protected branch and, where
  the check App has no riftseal check run, runs the reading check: an old pull request with no Permit gets a denied check, which
  is what the required check is for, at a cost of one App call plus the check per pull request, once, with no limit and no switch.
  The transition of a group stays with the U-190 observation. `RIFTSEAL_GITHUB_PROBE_S` (default `300`, at least `60`):
  the service probes `RIFTSEAL_GITHUB_WEBHOOK_PUBLIC_URL` with an unsigned POST; the pass is its own 401 with a probe echo keyed from
  the webhook secret (a 401 from another service is `E_WEBHOOK_FOREIGN`, any other answer `E_WEBHOOK_UNREACHABLE`); a failed probe
  logs `webhook.unreachable` and polls at once. While the probe fails, the poll and the probe both run every 60 s (the minimum);
  the first passing probe sets both back to their configured intervals. The probe also runs at every Permit issuance
  (`permit.issued`), so a webhook path that died after the last scheduled probe is found at the issuance: from the issuance to the
  PR head poll at most 60 s, to the group head at most another 60 s, plus the time of the checks and of the merge queue's group
  build, inside the 300 s lifetime of a default Permit (and its 30 s of leeway) even without any delivery. Neither has a setting
  that turns it off. `riftseal-provision env` reads the public
  URL from the check App's webhook configuration (GET /app/hook/config); the preflight's eighth line (`webhook`) compares the two and probes the
  URL once (it answers with its own listener when serve is not running), and on a pass names how many open pull requests on the
  protected branch have no riftseal check run yet.
