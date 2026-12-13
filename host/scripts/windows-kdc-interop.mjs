import { createServer } from 'vite';
import { createSocket } from 'node:dgram';
import { createConnection } from 'node:net';
import { mkdir, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { createHash, webcrypto } from 'node:crypto';
import process from 'node:process';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const HELP = [
  'Native Windows KDC interoperability probe (WinLab Kerberos client -> Windows KDC)',
  '',
  'Required environment:',
  '  WINLAB_KDC_HOST                 DC IPv4 address or DNS name',
  '  WINLAB_KDC_REALM                AD DNS realm, e.g. CORP.EXAMPLE.TEST',
  '  WINLAB_KDC_USER                 Test user or computer sAMAccountName (include $ for computers)',
  '  WINLAB_KDC_PASSWORD             Test user password',
  '  WINLAB_KDC_SPN                  Registered service SPN',
  '  WINLAB_KDC_SERVICE_ACCOUNT      Service account sAMAccountName',
  '  WINLAB_KDC_SERVICE_PASSWORD     Service account password',
  '',
  'Optional environment:',
  '  WINLAB_KDC_SERVICE_KIND         user (default) or computer',
  '  WINLAB_KDC_SERVICE_SALT         Override the service account AES salt',
  '  WINLAB_KDC_SERVICE_ITERATIONS   4096 (default)',
  '  WINLAB_KDC_PORT                 88 (default)',
  '  WINLAB_KDC_TRANSPORT            udp (default) or tcp',
  '  WINLAB_KDC_TIMEOUT_MS           8000 (default)',
  '  WINLAB_KDC_SERVER_LABEL         User-supplied KDC label for the capture manifest',
  '  WINLAB_KDC_CAPTURE_DIR          Optional directory for raw KDC response captures',
  '  WINLAB_KDC_CAPTURE_PAC          0 (default) or 1 to save the decrypted PAC',
  '',
  'Run from the host directory: npm run interop:windows-kdc',
  '',
  'The capture contains KDC replies, not requests, passwords, session keys or decrypted ticket parts.',
  'The optional PAC file contains account and group identity data; treat it as sensitive.',
  'The krbtgt key is not requested; KDC-owned PAC checksums are not verified.'
].join('\n') + '\n';

const argv = process.argv.slice(2);
if (argv.includes('--help') || argv.includes('-h')) {
  process.stdout.write(HELP);
  process.exit(0);
}

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error('Missing required environment variable: ' + name);
  return value;
}

function integerEnv(name, fallback, minimum, maximum) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(name + ' must be an integer between ' + minimum + ' and ' + maximum + '.');
  }
  return value;
}

function udpExchange(host, port, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = createSocket(host.includes(':') ? 'udp6' : 'udp4');
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch {}
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error('UDP KDC request timed out.')), timeoutMs);
    socket.once('error', error => finish(error));
    socket.once('message', message => finish(null, Uint8Array.from(message)));
    socket.send(Buffer.from(payload), port, host, error => {
      if (error) finish(error);
    });
  });
}

function tcpExchange(host, port, payload, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host, port });
    let settled = false;
    let received = Buffer.alloc(0);
    let expectedLength = null;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) {
        socket.destroy();
        reject(error);
      } else {
        socket.end();
        resolve(value);
      }
    };
    const timer = setTimeout(() => finish(new Error('TCP KDC request timed out.')), timeoutMs);
    socket.once('error', error => finish(error));
    socket.once('connect', () => {
      const frame = Buffer.allocUnsafe(4);
      frame.writeUInt32BE(payload.length, 0);
      socket.write(Buffer.concat([frame, Buffer.from(payload)]));
    });
    socket.on('data', chunk => {
      received = Buffer.concat([received, chunk]);
      if (expectedLength === null && received.length >= 4) {
        expectedLength = received.readUInt32BE(0);
        if (expectedLength < 1 || expectedLength > 1_048_576) {
          finish(new Error('TCP KDC response frame length is outside the supported range.'));
          return;
        }
      }
      if (expectedLength !== null && received.length >= expectedLength + 4) {
        finish(null, Uint8Array.from(received.subarray(4, expectedLength + 4)));
      }
    });
    socket.once('end', () => {
      if (!settled) finish(new Error('TCP KDC closed before a complete Kerberos response arrived.'));
    });
  });
}

const vite = await createServer({
  configFile: false,
  root: process.cwd(),
  logLevel: 'error',
  server: { middlewareMode: true },
  appType: 'custom'
});

try {
  const [
    { KerberosAsClient },
    { KerberosTgsClient },
    {
      kerberosAesDecrypt,
      kerberosAesStringToKey,
      kerberosComputerSalt,
      kerberosUserSalt
    },
    { decodeEncTicketPart },
    {
      decodePac,
      decodePacAuthorizationData,
      decodePacClientInfo,
      decodePacLogonInfo,
      decodePacRequestorSid,
      decodePacSignatureData,
      verifyPacServerSignature,
      PAC_BUFFER_TYPE
    }
  ] = await Promise.all([
    vite.ssrLoadModule('/src/engine/protocol/KerberosAsClient.ts'),
    vite.ssrLoadModule('/src/engine/protocol/KerberosTgsClient.ts'),
    vite.ssrLoadModule('/src/engine/protocol/KerberosAesCrypto.ts'),
    vite.ssrLoadModule('/src/engine/protocol/KerberosWire.ts'),
    vite.ssrLoadModule('/src/engine/protocol/KerberosPac.ts')
  ]);

  if (argv.includes('--check')) {
    process.stdout.write('Windows KDC interop harness loaded production AS, TGS, AES, ticket and PAC modules.\n');
    process.exitCode = 0;
  } else {
    const host = required('WINLAB_KDC_HOST');
    const realm = required('WINLAB_KDC_REALM').toUpperCase();
    const principal = required('WINLAB_KDC_USER');
    const password = required('WINLAB_KDC_PASSWORD');
    const spn = required('WINLAB_KDC_SPN');
    const serviceAccount = required('WINLAB_KDC_SERVICE_ACCOUNT');
    const servicePassword = required('WINLAB_KDC_SERVICE_PASSWORD');
    const serviceKind = (process.env.WINLAB_KDC_SERVICE_KIND || 'user').toLowerCase();
    const port = integerEnv('WINLAB_KDC_PORT', 88, 1, 65535);
    const timeoutMs = integerEnv('WINLAB_KDC_TIMEOUT_MS', 8000, 1000, 60000);
    const initialTransport = (process.env.WINLAB_KDC_TRANSPORT || 'udp').toLowerCase();
    const capturePacSetting = process.env.WINLAB_KDC_CAPTURE_PAC || '0';
    if (initialTransport !== 'udp' && initialTransport !== 'tcp') {
      throw new Error('WINLAB_KDC_TRANSPORT must be udp or tcp.');
    }
    if (serviceKind !== 'user' && serviceKind !== 'computer') {
      throw new Error('WINLAB_KDC_SERVICE_KIND must be user or computer.');
    }
    if (serviceKind === 'computer' && !serviceAccount.endsWith('$')) {
      throw new Error('Computer service accounts must include their trailing $ in WINLAB_KDC_SERVICE_ACCOUNT.');
    }
    if (capturePacSetting !== '0' && capturePacSetting !== '1') {
      throw new Error('WINLAB_KDC_CAPTURE_PAC must be 0 or 1.');
    }

    const captureDirectory = process.env.WINLAB_KDC_CAPTURE_DIR
      ? resolve(process.env.WINLAB_KDC_CAPTURE_DIR)
      : null;
    const capturePacEnabled = capturePacSetting === '1';
    if (capturePacEnabled && !captureDirectory) {
      throw new Error('WINLAB_KDC_CAPTURE_PAC=1 requires WINLAB_KDC_CAPTURE_DIR.');
    }

    const captureManifest = {
      format: 'winlab-native-kdc-capture-v1',
      capturedAt: new Date().toISOString(),
      serverLabel: process.env.WINLAB_KDC_SERVER_LABEL || null,
      serverLabelIsUserSupplied: !!process.env.WINLAB_KDC_SERVER_LABEL,
      target: { host, port },
      realm,
      clientPrincipal: principal,
      servicePrincipalName: spn,
      serviceAccount,
      serviceKind,
      responses: [],
      pac: null
    };

    async function writeCaptureManifest() {
      if (!captureDirectory) return;
      await mkdir(captureDirectory, { recursive: true });
      await writeFile(
        join(captureDirectory, 'manifest.json'),
        JSON.stringify(captureManifest, null, 2) + '\n'
      );
    }

    function classifyResponse(response) {
      if (response[0] === 0x7e) return 'krb-error';
      if (response[0] === 0x6b) return 'as-rep';
      if (response[0] === 0x6d) return 'tgs-rep';
      return 'unknown';
    }

    async function captureKdcResponse(stage, exchangeResult) {
      if (!captureDirectory) return;
      const response = exchangeResult.response;
      const kind = classifyResponse(response);
      const sequence = captureManifest.responses.filter(item => item.stage === stage).length + 1;
      const fileName = stage.toLowerCase() + '-'
        + String(sequence).padStart(2, '0') + '-' + kind + '.der';
      const bytes = Buffer.from(response);
      await mkdir(captureDirectory, { recursive: true });
      await writeFile(join(captureDirectory, fileName), bytes);
      captureManifest.responses.push({
        stage,
        transport: exchangeResult.transport,
        responseType: kind,
        byteLength: response.length,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        file: fileName
      });
      await writeCaptureManifest();
    }

    async function captureServicePac(value) {
      if (!capturePacEnabled) return;
      const bytes = Buffer.from(value);
      const fileName = 'service-ticket-pac.bin';
      await mkdir(captureDirectory, { recursive: true });
      await writeFile(join(captureDirectory, fileName), bytes);
      captureManifest.pac = {
        file: fileName,
        byteLength: value.length,
        sha256: createHash('sha256').update(bytes).digest('hex')
      };
      await writeCaptureManifest();
    }

    async function exchange(serverAddress, selectedTransport, requestPayload) {
      if (selectedTransport === 'udp' && requestPayload.length > 512) {
        return {
          ok: false,
          error: {
            code: 'KDC_REQUEST_TOO_BIG',
            message: 'Kerberos request exceeds the UDP datagram profile; retry with TCP.'
          }
        };
      }
      try {
        let response;
        let usedTransport = selectedTransport;
        if (selectedTransport === 'tcp') {
          response = await tcpExchange(serverAddress, port, requestPayload, timeoutMs);
        } else {
          try {
            response = await udpExchange(serverAddress, port, requestPayload, timeoutMs);
          } catch {
            process.stderr.write('UDP timed out or failed; retrying the identical request over TCP.\n');
            response = await tcpExchange(serverAddress, port, requestPayload, timeoutMs);
            usedTransport = 'tcp';
          }
        }
        return {
          ok: true,
          result: {
            transport: usedTransport,
            serverAddress,
            serverMachineId: 'external-windows-kdc',
            response,
            responsePayloadLength: response.length
          }
        };
      } catch (error) {
        return {
          ok: false,
          error: {
            code: 'KDC_TRANSPORT_FAILURE',
            message: error instanceof Error ? error.message : 'Native KDC transport failed.'
          }
        };
      }
    }

    const transport = {
      async exchangeAs(_labId, _callerMachineId, _runtimeId, serverAddress, selectedTransport, requestPayload) {
        const result = await exchange(serverAddress, selectedTransport, requestPayload);
        if (result.ok) await captureKdcResponse('AS', result.result);
        return result;
      },
      async exchangeTgs(_labId, _callerMachineId, _runtimeId, serverAddress, selectedTransport, requestPayload) {
        const result = await exchange(serverAddress, selectedTransport, requestPayload);
        if (result.ok) await captureKdcResponse('TGS', result.result);
        return result;
      }
    };
    await writeCaptureManifest();
    if (captureDirectory) {
      process.stderr.write('Native KDC response capture enabled: ' + captureDirectory + '\n');
    }

    const clientContext = {
      labId: 'native-windows-kdc-interop',
      callerMachineId: 'winlab-interop-client',
      runtimeId: 'winlab-interop-runtime',
      serverAddress: host,
      transport: initialTransport
    };
    const asClient = new KerberosAsClient(transport, () => Date.now(), webcrypto);
    const tgtResult = await asClient.requestTgt({
      ...clientContext,
      realm,
      principal,
      password
    });
    if (!tgtResult.ok) {
      throw new Error('AS exchange failed: ' + tgtResult.error.code + ': ' + tgtResult.error.message);
    }

    const tgsClient = new KerberosTgsClient(transport, () => Date.now(), webcrypto);
    const serviceTicketResult = await tgsClient.requestServiceTicket({
      ...clientContext,
      tgt: tgtResult.result,
      servicePrincipalName: spn
    });
    if (!serviceTicketResult.ok) {
      throw new Error('TGS exchange failed: ' + serviceTicketResult.error.code + ': ' + serviceTicketResult.error.message);
    }

    let serviceKey = null;
    let ticketPlaintext = null;
    let pacBytes = null;
    try {
      const ticket = serviceTicketResult.result.ticket;
      const etype = ticket.encryptedPart.etype;
      if (etype !== 17 && etype !== 18) {
        throw new Error('Windows KDC returned an unsupported service-ticket encryption type: ' + etype);
      }
      const salt = process.env.WINLAB_KDC_SERVICE_SALT || (serviceKind === 'computer'
        ? kerberosComputerSalt(realm, serviceAccount)
        : kerberosUserSalt(realm, serviceAccount));
      const serviceIterations = integerEnv('WINLAB_KDC_SERVICE_ITERATIONS', 4096, 1, 1_000_000);
      serviceKey = await kerberosAesStringToKey(
        servicePassword,
        salt,
        etype === 18 ? 32 : 16,
        serviceIterations,
        webcrypto
      );
      ticketPlaintext = await kerberosAesDecrypt(serviceKey, 2, ticket.encryptedPart.cipher, webcrypto);
      const ticketPart = decodeEncTicketPart(ticketPlaintext);
      pacBytes = decodePacAuthorizationData(ticketPart.authorizationData || []);
      if (!pacBytes) throw new Error('The Windows service ticket does not contain an AD-WIN2K-PAC.');

      // Save the original PAC before parsing it so a real Windows encoding
      // that exposes a decoder gap can be inspected without regenerating it.
      await captureServicePac(pacBytes);
      const buffers = decodePac(pacBytes);
      if (captureManifest.pac) {
        captureManifest.pac.buffers = buffers.map(buffer => ({
          type: buffer.type,
          byteLength: buffer.data.length
        }));
        await writeCaptureManifest();
      }

      const findBuffer = type => buffers.find(buffer => buffer.type === type);
      const logonBuffer = findBuffer(PAC_BUFFER_TYPE.LOGON_INFO);
      const clientBuffer = findBuffer(PAC_BUFFER_TYPE.CLIENT_INFO);
      const requestorBuffer = findBuffer(PAC_BUFFER_TYPE.REQUESTOR_SID);
      const serverChecksumBuffer = findBuffer(PAC_BUFFER_TYPE.SERVER_CHECKSUM);
      const kdcChecksumBuffer = findBuffer(PAC_BUFFER_TYPE.KDC_CHECKSUM);
      if (!logonBuffer || !clientBuffer || !serverChecksumBuffer || !kdcChecksumBuffer) {
        throw new Error('The Windows PAC is missing a required logon, client or signature buffer.');
      }

      const logonInfo = decodePacLogonInfo(logonBuffer.data);
      const clientInfo = decodePacClientInfo(clientBuffer.data);
      const requestorSid = requestorBuffer ? decodePacRequestorSid(requestorBuffer.data) : null;
      const serverChecksum = decodePacSignatureData(serverChecksumBuffer.data);
      const kdcChecksum = decodePacSignatureData(kdcChecksumBuffer.data);
      const serverChecksumValid = await verifyPacServerSignature(pacBytes, serviceKey);
      if (!serverChecksumValid) {
        throw new Error('PAC_SERVER_CHECKSUM verification failed with the service account AES key.');
      }
      if (logonInfo.accountName.toLowerCase() !== principal.toLowerCase()
        || clientInfo.accountName.toLowerCase() !== principal.toLowerCase()) {
        throw new Error('PAC account identity does not match the requested sAMAccountName.');
      }
      if (requestorSid && requestorSid !== logonInfo.domainSid + '-' + logonInfo.userId) {
        throw new Error('PAC_REQUESTOR_SID does not match LogonDomainId + UserId.');
      }

      const report = {
        target: host + ':' + port,
        realm,
        principal,
        servicePrincipalName: spn,
        ticketEncryptionType: etype,
        tgtEncryptionType: tgtResult.result.sessionKey.etype,
        pac: {
          bufferTypes: buffers.map(buffer => buffer.type),
          accountName: logonInfo.accountName,
          fullName: logonInfo.fullName,
          domainNetbiosName: logonInfo.domainNetbiosName,
          domainSid: logonInfo.domainSid,
          userId: logonInfo.userId,
          primaryGroupId: logonInfo.primaryGroupId,
          groupCount: logonInfo.groupIds.length,
          extraSidCount: logonInfo.extraSids.length,
          resourceGroupCount: logonInfo.resourceGroupIds.length,
          clientInfoAccountName: clientInfo.accountName,
          requestorSid,
          requestorSidBufferPresent: requestorSid !== null,
          serverChecksum: { signatureType: serverChecksum.signatureType, verified: true },
          kdcChecksum: {
            signatureType: kdcChecksum.signatureType,
            verified: false,
            reason: 'The krbtgt key is not available to this client-side interoperability probe.'
          }
        }
      };
      process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    } finally {
      serviceKey?.fill(0);
      ticketPlaintext?.fill(0);
      pacBytes?.fill(0);
      tgtResult.result.sessionKey.value.fill(0);
      serviceTicketResult.result.sessionKey.value.fill(0);
    }
  }
} finally {
  await vite.close();
}
