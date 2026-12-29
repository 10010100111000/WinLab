> **Status: optional, non-blocking experiment.** WinLab is a browser-based Active Directory teaching simulator. This probe checks only whether the simulator's Kerberos client can consume responses from an external Windows KDC. It does not turn WinLab into a native Windows KDC, and it is not required to build, run, test or release the simulator.

# Native Windows KDC interoperability probe

## Scope

This probe exercises the production WinLab Kerberos client and PAC decoder against a real Windows Domain Controller:

1. AS exchange: WinLab client obtains a TGT from the Windows KDC using AES pre-authentication.
2. TGS exchange: WinLab client requests a service ticket for a registered SPN.
3. Ticket inspection: the probe derives the service account AES key, decrypts the service ticket, and decodes the Windows-issued PAC.
4. PAC validation: the probe checks PAC identity fields and verifies PAC_SERVER_CHECKSUM with the service account key. PAC_REQUESTOR_SID is optional in the service-ticket PAC because MS-KILE recommends that it be included only in TGTs; if present, the probe validates it against LogonDomainId + UserId.

This is the client-to-Windows-KDC direction only. It does **not** make the browser-hosted WinLab KDC a real UDP/TCP endpoint, and it does not test whether Windows services accept tickets issued by the simulator. That outbound direction remains deferred until the Host KDC has a real socket-facing service adapter and a controlled domain key boundary.

The probe cannot verify PAC_KDC_CHECKSUM, PAC_TICKET_CHECKSUM or PAC_EXTENDED_KDC_CHECKSUM because it deliberately does not obtain or export the domain krbtgt key. A valid PAC_SERVER_CHECKSUM alone is not proof of a fully valid PAC.

## Windows test-domain preparation

Only if this optional experiment is deliberately run, use a disposable Windows Server domain and non-privileged test accounts. The KDC must be reachable from the machine running the probe on UDP/TCP 88.

The AS client principal can be either a user or a computer account. For a computer-account test, set WINLAB_KDC_USER to the computer sAMAccountName including its trailing $, and use that machine account's current password. To test the same machine as the service principal, also set WINLAB_KDC_SERVICE_ACCOUNT to the same sAMAccountName and WINLAB_KDC_SERVICE_KIND=computer; request a HOST/<machine-fqdn> SPN registered on that computer account.

Create a test user and a service account. Register the SPN on the service account, for example:

~~~powershell
setspn -S HTTP/app.corp.example.test CORP\svc-http
~~~

Use AES-enabled accounts and a service SPN that resolves to the service account whose password is supplied to the probe. For a computer service account, set WINLAB_KDC_SERVICE_KIND=computer and include the trailing $ in WINLAB_KDC_SERVICE_ACCOUNT. The default service salt follows the account-name convention implemented by the WinLab Kerberos crypto module. If the account uses a different salt or PBKDF2 iteration count, set WINLAB_KDC_SERVICE_SALT and WINLAB_KDC_SERVICE_ITERATIONS to the exact values used when the account's AES key was generated.

Keep the user and service account passwords in environment variables. Do not put them in command-line arguments, repository files, issue comments or CI secrets for ordinary pull-request builds.

## Run

From host/, set:

- WINLAB_KDC_HOST: Domain Controller IPv4 address or DNS name.
- WINLAB_KDC_REALM: AD DNS realm, e.g. CORP.EXAMPLE.TEST.
- WINLAB_KDC_USER: test user's sAMAccountName.
- WINLAB_KDC_PASSWORD: test user's password.
- WINLAB_KDC_SPN: registered service SPN, e.g. HTTP/app.corp.example.test.
- WINLAB_KDC_SERVICE_ACCOUNT: service account sAMAccountName.
- WINLAB_KDC_SERVICE_PASSWORD: service account password.

Optional settings:

- WINLAB_KDC_SERVICE_KIND: user (default) or computer.
- WINLAB_KDC_SERVICE_SALT: optional exact AES salt override for accounts with a non-default principal salt.
- WINLAB_KDC_SERVICE_ITERATIONS: PBKDF2 iteration count, default 4096.
- WINLAB_KDC_PORT: 88 (default).
- WINLAB_KDC_TRANSPORT: udp (default) or tcp.
- WINLAB_KDC_TIMEOUT_MS: 8000 (default).

Run:

~~~bash
npm run interop:windows-kdc
~~~

The probe prints a JSON summary. It never prints either password or raw ticket / PAC bytes.

## Acceptance boundary

A successful run establishes that the production WinLab client can complete a password-based AS exchange and a same-realm TGS exchange with the tested Windows KDC, decrypt the service ticket with the supplied service key, parse the returned PAC profile, match PAC account identity to the requested user or computer principal, and verify the service-key PAC checksum. When the AS principal is a computer account, the run additionally exercises Windows machine-account pre-authentication and AES service-key derivation.

It does not establish:

- Verification of KDC-owned PAC checksums without the krbtgt key.
- Native Windows acceptance of tickets issued by the simulator.
- Full MS-PAC coverage, all optional PAC buffers, delegation, cross-domain trust or native Windows service authorization.
- Windows Server interoperability outside the exact version, domain configuration, encryption policy and account setup used in the test.

This probe is an optional compatibility experiment for the WinLab Kerberos client only. It is not part of the teaching simulator's required workflow, CI gate or release acceptance. Ordinary development and testing do not require a Windows Server installation, external Domain Controller, domain accounts or PAC captures. The core simulator is validated against protocol specifications, independent test vectors, independently assembled wire fixtures, negative/replay tests and multi-machine browser tests.
