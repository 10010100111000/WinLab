import type { LabWorld } from '../world/LabWorld';
import type { MachineKernel } from '../machine/MachineKernel';
import type { MachineSamEngine } from '../machine/MachineSamEngine';
import type { LsassSessionEngine } from '../security/LsassSessionEngine';
import { srmAccessCheck } from '../security/SecurityReferenceMonitor';
import { TokenAccess } from '../security/TokenManager';
import { logonFailureStatus, sensitivePrivilegesOf,
  type LogonFailureStatus } from '../security/LogonAuditStatus';

/**
 * Workgroup SMB (Lab 26): the minimal real client/server path for
 * local-account file sharing between two machines.
 *
 * Truth ownership:
 * - The share table is the server's `os.smb` extension (the same state
 *   Get-SmbShare / net share / Computer Management edit).
 * - Files are the server's `os.fs` tree; NTFS DACLs on those nodes are
 *   evaluated with the host SRM against the authenticated token.
 * - Authentication is the server SAM (`MachineSamEngine.verifyPrincipal`);
 *   a client never gains rights by merely naming a user. A successful
 *   SESSION_SETUP registers a Network logon session (LSA) and, when the
 *   server's audit policy enables it, a 4624 event in `os.events`,
 *   plus a 4672 when the issued token holds sensitive privileges and
 *   Audit Special Logon (success) is enabled.
 * - Transport is real: every stage is delivered through
 *   `VirtualNetwork.send` to TCP/445, so routing, the server firewall
 *   and the LanmanServer listener all participate. The handler bound
 *   on 445 executes the stage server-side.
 * - Sessions / tree connects / open files are volatile server state
 *   (`lab.smbServer`), published for Get-SmbSession / Get-SmbOpenFile /
 *   fsmgmt and for the lab checker. SMB SessionId/FileId are their own
 *   identifiers, independent of LSA logon ids.
 * - Client connections are volatile client state (`lab.smbClient`) for
 *   Get-SmbConnection. Mappings stay in the client's `os.netuse`.
 *
 * Dialect negotiation offers SMB 2.0.2..3.1.1 and selects 3.1.1.
 * Signing/encryption follow configuration: the server requires
 * signing by default (Windows Server 2025 behaviour), a share with
 * EncryptData requires an encrypted tree connect, and the negotiated
 * Signed/Encrypted flags are reported from the session, never
 * inferred from the dialect.
 */

export const SMB_PORT = 445;
const DIALECTS = ['2.0.2', '2.1', '3.0', '3.0.2', '3.1.1'] as const;

export type SmbStage =
  | 'tcp' | 'negotiate' | 'session-setup' | 'tree-connect'
  | 'create' | 'read' | 'write' | 'close' | 'query';

export interface SmbStageRecord {
  stage: SmbStage;
  ok: boolean;
  at: string;
  server: string;
  share?: string;
  path?: string;
  detail?: string;
  code?: number;
}

export interface SmbServerSession {
  sessionId: string;
  clientMachineId: string;
  clientComputerName: string;
  clientAddress: string;
  clientUserName: string;
  userSid: string;
  tokenSids: string[];
  dialect: string;
  signed: boolean;
  authPackage: string;
  logonId: string;
  createdAt: string;
  trees: Record<string, { share: string; encrypted: boolean }>;
}

export interface SmbOpenFile {
  fileId: string;
  sessionId: string;
  clientMachineId: string;
  clientComputerName: string;
  clientUserName: string;
  share: string;
  path: string;
  access: 'read' | 'write';
  openedAt: string;
}

interface SmbServerState {
  sessions: SmbServerSession[];
  openFiles: SmbOpenFile[];
  stages: SmbStageRecord[];
  nextSession: number;
  nextFile: number;
}

export interface SmbClientConnection {
  serverName: string;
  serverAddress: string;
  shareName: string;
  userName: string;
  credential: string;
  dialect: string;
  signed: boolean;
  encrypted: boolean;
  sessionId: string;
  clientContext: string;
  connectedAt: string;
}

interface SmbClientState {
  connections: SmbClientConnection[];
  stages: SmbStageRecord[];
}

interface ShareEntry {
  name: string;
  path: string;
  description?: string;
  special?: boolean;
  encryptData?: boolean;
  access?: Array<{ account: string; right: string; type: string }>;
}

interface FsNode {
  type?: string;
  name?: string;
  content?: string;
  children?: Record<string, FsNode>;
  fileId?: string;
  security?: {
    owner?: string | null;
    aces?: Array<{ sid: string; type: string; mask?: number; rights?: string; inheritOnly?: boolean }>
  };
}

interface SmbConfig {
  enableSMB1Protocol?: boolean;
  enableSMB2Protocol?: boolean;
  requireSecuritySignature?: boolean;
  encryptData?: boolean;
}

export interface SmbRequest {
  command: 'negotiate' | 'session-setup' | 'tree-connect' | 'tree-disconnect'
    | 'create' | 'read' | 'write' | 'close' | 'list-shares' | 'session-close';
  clientContext?: string;
  username?: string;
  password?: string;
  share?: string;
  path?: string;
  access?: 'read' | 'write';
  content?: string;
  sessionId?: string;
  fileId?: string;
}

export interface SmbResponse {
  ok: boolean;
  stage: SmbStage;
  code?: number;
  error?: string;
  dialect?: string;
  signed?: boolean;
  encrypted?: boolean;
  sessionId?: string;
  userName?: string;
  fileId?: string;
  content?: string;
  entries?: Array<{ name: string; type: string; size: number }>;
  shares?: Array<{ name: string; description?: string; special?: boolean }>;
}

// Coarse right bits matching js/model/fs.js RIGHT_MASK, the mask
// space guest NTFS ACE rights bundles translate into.
const READ_MASK = 0x1;
const WRITE_MASK = 0x2;
const SHARE_RIGHT_MASK: Record<string, number> = {
  read: READ_MASK,
  change: READ_MASK | WRITE_MASK | 0x10000, // + DELETE
  full: 0x1f01ff
};
const ACE_RIGHT_MASK: Record<string, number> = {
  F: 0x1 | 0x2 | 0x20 | 0x10000 | 0x20000 | 0x40000 | 0x80000,
  M: 0x1 | 0x2 | 0x20 | 0x10000 | 0x20000,
  RX: 0x1 | 0x20 | 0x20000,
  R: 0x1 | 0x20000,
  W: 0x2 | 0x20000
};
function aceMask(ace: { mask?: number; rights?: string }): number {
  if (typeof ace.mask === 'number') return ace.mask;
  return ACE_RIGHT_MASK[ace.rights ?? ''] ?? 0;
}

function serverState(machine: MachineKernel): SmbServerState {
  let state = machine.getVolatile<SmbServerState>('lab.smbServer');
  if (!state) {
    state = { sessions: [], openFiles: [], stages: [], nextSession: 0x1000, nextFile: 0x2000 };
    machine.setVolatile('lab.smbServer', state);
  }
  return state;
}

function clientState(machine: MachineKernel): SmbClientState {
  let state = machine.getVolatile<SmbClientState>('lab.smbClient');
  if (!state) {
    state = { connections: [], stages: [] };
    machine.setVolatile('lab.smbClient', state);
  }
  return state;
}

function recordStage(state: { stages: SmbStageRecord[] }, rec: SmbStageRecord): void {
  state.stages.push(rec);
  if (state.stages.length > 300) state.stages.splice(0, state.stages.length - 300);
}

function fsNodeAt(machine: MachineKernel, path: string): FsNode | undefined {
  const fs = machine.getExtensionState<{ drives?: Record<string, FsNode>; files?: Record<string, FsNode> }>('os.fs');
  const parts = path.replace(/^[a-z]:\\/i, '').split('\\').filter(Boolean);
  let node: FsNode | undefined = fs?.drives?.C;
  for (const part of parts) {
    node = node?.children?.[part.toLowerCase()];
    if (!node) return undefined;
  }
  return node?.fileId ? (fs?.files?.[node.fileId] ?? node) : node;
}

function ensureFsParent(machine: MachineKernel, path: string): FsNode | undefined {
  const fs = machine.getExtensionState<{ drives?: Record<string, FsNode> }>('os.fs');
  const parts = path.replace(/^[a-z]:\\/i, '').split('\\').filter(Boolean);
  let node: FsNode | undefined = fs?.drives?.C;
  for (const part of parts.slice(0, -1)) {
    if (!node) return undefined;
    node.children = node.children ?? {};
    const key = part.toLowerCase();
    if (!node.children[key]) node.children[key] = { type: 'dir', name: part, children: {} };
    node = node.children[key];
  }
  return node;
}

export class WorkgroupSmbEngine {
  constructor(
    private readonly world: LabWorld,
    private readonly labId: string,
    private readonly sam: MachineSamEngine,
    private readonly lsass: LsassSessionEngine
  ) {}

  /** Bind the real SMB handler on TCP/445, replacing the role
   *  placeholder while LanmanServer runs. */
  attachServer(server: MachineKernel): void {
    const existing = server.ports.list()
      .find(b => b.protocol === 'tcp' && b.port === SMB_PORT && b.serviceName === 'LanmanServer');
    if (existing && existing.description === 'SMB Server (workgroup)') return;
    if (existing) server.ports.unbind(existing.protocol, existing.port, existing.address);
    server.ports.bind(
      { protocol: 'tcp', port: SMB_PORT, serviceName: 'LanmanServer', description: 'SMB Server (workgroup)' },
      async packet => {
        const payload = packet.payload as { probe?: boolean; smb?: SmbRequest } | undefined;
        if (payload?.probe || !payload?.smb) return { probe: true, service: 'LanmanServer' };
        return this.handleServerCommand(server, packet.srcMachineId, packet.srcIp, payload.smb);
      }
    );
  }

  /**
   * One client operation. `serverAddress` is already resolved by the
   * client (hosts/DNS); this engine never resolves names itself, so a
   * name-resolution failure stays a client-side stage.
   */
  async request(
    clientMachineId: string,
    args: SmbRequest & { serverName: string; serverAddress: string }
  ): Promise<SmbResponse> {
    const client = this.world.getMachine(clientMachineId);
    if (!client) return { ok: false, stage: 'tcp', code: 53, error: 'The network path was not found.' };
    const { serverName, serverAddress, ...smb } = args;
    const sent = await this.world.network.send(clientMachineId, serverAddress, 'tcp', SMB_PORT, { smb });
    const cState = clientState(client);
    if (!sent.accepted) {
      const code = sent.code === 'PORT_CLOSED' ? 53 : 53;
      recordStage(cState, {
        stage: 'tcp', ok: false, at: new Date().toISOString(), server: serverName,
        share: smb.share, code, detail: sent.error
      });
      client.setVolatile('lab.smbClient', cState);
      return { ok: false, stage: 'tcp', code, error: 'The network path was not found.' };
    }
    const response = sent.response as SmbResponse;
    recordStage(cState, {
      stage: response.stage, ok: response.ok, at: new Date().toISOString(),
      server: serverName, share: smb.share, path: smb.path,
      code: response.code, detail: response.error
    });
    if (response.ok && smb.command === 'tree-connect' && response.sessionId) {
      const context = smb.clientContext ?? 'default';
      const userName = response.userName ?? smb.username ?? '';
      cState.connections = cState.connections.filter(c =>
        !(c.serverAddress === serverAddress && c.shareName.toLowerCase() === (smb.share ?? '').toLowerCase()
          && c.clientContext === context));
      cState.connections.push({
        serverName, serverAddress, shareName: smb.share ?? '', userName,
        credential: userName, dialect: response.dialect ?? '3.1.1',
        signed: !!response.signed, encrypted: !!response.encrypted,
        sessionId: response.sessionId, clientContext: context,
        connectedAt: new Date().toISOString()
      });
    }
    if (smb.command === 'tree-disconnect' || smb.command === 'session-close') {
      const context = smb.clientContext ?? 'default';
      cState.connections = cState.connections.filter(c =>
        !(c.serverAddress === serverAddress && c.clientContext === context
          && (smb.command === 'session-close'
            || c.shareName.toLowerCase() === (smb.share ?? '').toLowerCase())));
    }
    client.setVolatile('lab.smbClient', cState);
    return response;
  }

  /** Server-side views for Get-SmbSession / Get-SmbOpenFile / fsmgmt. */
  serverView(machineId: string) {
    const machine = this.world.getMachine(machineId);
    if (!machine) return { sessions: [], openFiles: [], stages: [] };
    const state = serverState(machine);
    return {
      sessions: state.sessions.map(s => ({
        sessionId: s.sessionId,
        clientComputerName: s.clientComputerName,
        clientUserName: s.clientUserName,
        dialect: s.dialect,
        signed: s.signed,
        numOpens: state.openFiles.filter(f => f.sessionId === s.sessionId).length,
        shares: Object.values(s.trees).map(t => ({ share: t.share, encrypted: t.encrypted })),
        createdAt: s.createdAt
      })),
      openFiles: state.openFiles.map(f => ({ ...f })),
      stages: [...state.stages]
    };
  }

  clientView(machineId: string) {
    const machine = this.world.getMachine(machineId);
    if (!machine) return { connections: [], stages: [] };
    const state = clientState(machine);
    const server = (address: string) => this.world.network.ownerOf(address)?.machine;
    return {
      connections: state.connections.map(c => {
        const srv = server(c.serverAddress);
        const opens = srv
          ? serverState(srv).openFiles.filter(f => f.sessionId === c.sessionId
              && f.share.toLowerCase() === c.shareName.toLowerCase()).length
          : 0;
        return { ...c, numOpens: opens };
      }),
      stages: [...state.stages]
    };
  }

  private sharesOf(server: MachineKernel): ShareEntry[] {
    return server.getExtensionState<{ shares?: ShareEntry[] }>('os.smb')?.shares ?? [];
  }

  private configOf(server: MachineKernel): Required<SmbConfig> {
    const cfg = server.getExtensionState<SmbConfig>('os.smbConfig') ?? {};
    return {
      enableSMB1Protocol: cfg.enableSMB1Protocol ?? false,
      enableSMB2Protocol: cfg.enableSMB2Protocol ?? true,
      requireSecuritySignature: cfg.requireSecuritySignature ?? true,
      encryptData: cfg.encryptData ?? false
    };
  }

  private async handleServerCommand(
    server: MachineKernel,
    clientMachineId: string,
    clientAddress: string,
    req: SmbRequest
  ): Promise<SmbResponse> {
    const state = serverState(server);
    const client = this.world.getMachine(clientMachineId);
    const clientName = client?.identity.computerName ?? clientMachineId;
    const fail = (stage: SmbStage, code: number, error: string): SmbResponse => {
      recordStage(state, {
        stage, ok: false, at: new Date().toISOString(), server: server.identity.computerName,
        share: req.share, path: req.path, code, detail: error
      });
      server.setVolatile('lab.smbServer', state);
      return { ok: false, stage, code, error };
    };
    const succeed = (stage: SmbStage, extra: Partial<SmbResponse> = {}): SmbResponse => {
      recordStage(state, {
        stage, ok: true, at: new Date().toISOString(), server: server.identity.computerName,
        share: req.share, path: req.path
      });
      server.setVolatile('lab.smbServer', state);
      return { ok: true, stage, ...extra };
    };

    if (server.services.get('LanmanServer')?.status !== 'running') {
      return fail('tcp', 53, 'The network path was not found.');
    }
    const config = this.configOf(server);

    switch (req.command) {
      case 'negotiate': {
        if (!config.enableSMB2Protocol) return fail('negotiate', 53, 'The network path was not found.');
        return succeed('negotiate', { dialect: DIALECTS[DIALECTS.length - 1], signed: config.requireSecuritySignature });
      }
      case 'session-setup': {
        const username = (req.username ?? '').split('\\').pop() ?? '';
        const checked = await this.sam.verifyPrincipal(this.labId, server.id, username, req.password ?? '');
        if (!checked.ok) {
          const failure = logonFailureStatus(checked.code, checked.accountExists);
          // 4776 Error Code is the specific NTSTATUS (the 4625
          // SubStatus; Status when SubStatus carries no detail).
          this.writeCredentialValidation(server, username, clientName,
            failure.subStatus === '0x0' ? failure.status : failure.subStatus);
          this.writeLogonEvent(server, 4625, username, clientName, clientAddress, null, null, failure);
          return fail('session-setup', 1326, 'The user name or password is incorrect.');
        }
        const { principal } = checked;
        // Network logon token: SAM groups + NETWORK (S-1-5-2) +
        // Authenticated Users; no INTERACTIVE.
        const tokenSids = [...new Set([...principal.tokenSids, 'S-1-5-2', 'S-1-5-11'])];
        const logon = this.lsass.registerLogonSession({
          labId: this.labId,
          machineId: server.id,
          machineName: server.identity.computerName,
          username: principal.name,
          domain: server.identity.computerName,
          principalSid: principal.sid,
          tokenSids,
          logonType: 'Network',
          authPackage: 'NTLM',
          logonServer: server.identity.computerName,
          desktop: false,
          replaceExisting: false
        });
        const session: SmbServerSession = {
          sessionId: `0x${(state.nextSession++).toString(16)}`,
          clientMachineId,
          clientComputerName: clientName,
          clientAddress,
          clientUserName: `${server.identity.computerName}\\${principal.name}`,
          userSid: principal.sid,
          tokenSids,
          dialect: '3.1.1',
          signed: config.requireSecuritySignature,
          authPackage: 'NTLM',
          logonId: logon.logonId,
          createdAt: new Date().toISOString(),
          trees: {}
        };
        state.sessions.push(session);
        this.writeCredentialValidation(server, principal.name, clientName, '0x0');
        this.writeLogonEvent(server, 4624, principal.name, clientName, clientAddress, logon.logonId, principal.sid);
        this.writeSpecialLogonEvent(server, principal.name, principal.sid, logon);
        return succeed('session-setup', {
          sessionId: session.sessionId, userName: session.clientUserName,
          dialect: session.dialect, signed: session.signed
        });
      }
      case 'list-shares': {
        const session = this.sessionOf(state, req, clientMachineId);
        if (!session) return fail('query', 5, 'Access is denied.');
        return succeed('query', {
          shares: this.sharesOf(server)
            .filter(s => !s.special)
            .map(s => ({ name: s.name, description: s.description, special: !!s.special }))
        });
      }
      case 'tree-connect': {
        const session = this.sessionOf(state, req, clientMachineId);
        if (!session) return fail('tree-connect', 5, 'Access is denied.');
        const share = this.sharesOf(server).find(s => s.name.toLowerCase() === (req.share ?? '').toLowerCase());
        if (!share) return fail('tree-connect', 67, 'The network name cannot be found.');
        if (!this.shareAllows(server, share, session, READ_MASK)
          && !this.shareAllows(server, share, session, WRITE_MASK)) {
          return fail('tree-connect', 5, 'Access is denied.');
        }
        const encrypted = !!(share.encryptData || config.encryptData);
        session.trees[share.name.toLowerCase()] = { share: share.name, encrypted };
        return succeed('tree-connect', {
          sessionId: session.sessionId, userName: session.clientUserName,
          dialect: session.dialect, signed: session.signed, encrypted
        });
      }
      case 'tree-disconnect': {
        const session = this.sessionOf(state, req, clientMachineId);
        if (session && req.share) delete session.trees[req.share.toLowerCase()];
        return succeed('close');
      }
      case 'session-close': {
        const session = this.sessionOf(state, req, clientMachineId);
        if (session) {
          state.sessions = state.sessions.filter(s => s !== session);
          state.openFiles = state.openFiles.filter(f => f.sessionId !== session.sessionId);
          this.lsass.logoffSession(this.labId, server.id, session.logonId);
          this.writeLogoffEvent(server, session);
        }
        return succeed('close');
      }
      case 'create':
      case 'read':
      case 'write': {
        const session = this.sessionOf(state, req, clientMachineId);
        if (!session) return fail('create', 5, 'Access is denied.');
        const share = this.sharesOf(server).find(s => s.name.toLowerCase() === (req.share ?? '').toLowerCase());
        if (!share || !session.trees[share.name.toLowerCase()]) {
          return fail('tree-connect', 67, 'The network name cannot be found.');
        }
        const access = req.access ?? (req.command === 'write' ? 'write' : 'read');
        const mask = access === 'write' ? WRITE_MASK : READ_MASK;
        const rel = (req.path ?? '').replace(/^\\+/, '');
        const fullPath = share.path.replace(/\\$/, '') + (rel ? `\\${rel}` : '');
        if (!this.shareAllows(server, share, session, mask)) {
          return fail('create', 5, 'Access is denied.');
        }
        const node = fsNodeAt(server, fullPath);
        if (req.command === 'write') {
          if (!node && !ensureFsParent(server, fullPath)) return fail('create', 3, 'The system cannot find the path specified.');
          if (node && !this.ntfsAllows(node, session, mask)) return fail('create', 5, 'Access is denied.');
          const parent = ensureFsParent(server, fullPath);
          const leaf = rel.split('\\').filter(Boolean).pop() ?? '';
          if (!parent || !leaf) return fail('create', 3, 'The system cannot find the path specified.');
          parent.children = parent.children ?? {};
          const existing = parent.children[leaf.toLowerCase()];
          if (existing?.type === 'dir') return fail('create', 5, 'Access is denied.');
          if (existing) existing.content = req.content ?? '';
          else parent.children[leaf.toLowerCase()] = { type: 'file', name: leaf, content: req.content ?? '' };
          this.touchFs(server);
          return succeed('write');
        }
        if (!node) return fail('create', 2, 'The system cannot find the file specified.');
        if (!this.ntfsAllows(node, session, mask)) return fail('create', 5, 'Access is denied.');
        if (req.command === 'read') {
          if (node.type === 'dir') {
            return succeed('read', {
              entries: Object.values(node.children ?? {}).map(child => ({
                name: child.name ?? '', type: child.type ?? 'file',
                size: child.type === 'file' ? (child.content ?? '').length : 0
              }))
            });
          }
          return succeed('read', { content: node.content ?? '' });
        }
        // create: a held handle (open file) until close.
        const file: SmbOpenFile = {
          fileId: `0x${(state.nextFile++).toString(16)}`,
          sessionId: session.sessionId,
          clientMachineId,
          clientComputerName: clientName,
          clientUserName: session.clientUserName,
          share: share.name,
          path: fullPath,
          access,
          openedAt: new Date().toISOString()
        };
        state.openFiles.push(file);
        return succeed('create', {
          fileId: file.fileId, sessionId: session.sessionId,
          content: node.type === 'file' ? (node.content ?? '') : undefined,
          entries: node.type === 'dir'
            ? Object.values(node.children ?? {}).map(child => ({
                name: child.name ?? '', type: child.type ?? 'file',
                size: child.type === 'file' ? (child.content ?? '').length : 0
              }))
            : undefined
        });
      }
      case 'close': {
        const before = state.openFiles.length;
        state.openFiles = state.openFiles.filter(f =>
          !(f.fileId === req.fileId && f.clientMachineId === clientMachineId));
        if (state.openFiles.length === before) return fail('close', 6, 'The handle is invalid.');
        return succeed('close');
      }
      default:
        return fail('query', 50, 'The request is not supported.');
    }
  }

  private sessionOf(state: SmbServerState, req: SmbRequest, clientMachineId: string): SmbServerSession | undefined {
    return state.sessions.find(s => s.sessionId === req.sessionId && s.clientMachineId === clientMachineId);
  }

  /** Share permission check: allow entries grant, deny entries win.
   *  Special shares (C$/ADMIN$/IPC$) are administrators-only. */
  private shareAllows(server: MachineKernel, share: ShareEntry, session: SmbServerSession, mask: number): boolean {
    if (share.special) return session.tokenSids.includes('S-1-5-32-544');
    let granted = 0;
    for (const entry of share.access ?? []) {
      if (!this.accountMatches(server, entry.account, session)) continue;
      const rightMask = SHARE_RIGHT_MASK[entry.right.toLowerCase()] ?? 0;
      if (entry.type.toLowerCase() === 'deny') {
        if ((rightMask & mask) !== 0) return false;
      } else {
        granted |= rightMask;
      }
    }
    return (granted & mask) === mask;
  }

  private accountMatches(server: MachineKernel, account: string, session: SmbServerSession): boolean {
    const name = account.split('\\').pop() ?? account;
    if (name.toLowerCase() === 'everyone') return session.tokenSids.includes('S-1-1-0');
    if (name.toLowerCase() === 'authenticated users') return session.tokenSids.includes('S-1-5-11');
    if (name.toLowerCase() === 'administrators') return session.tokenSids.includes('S-1-5-32-544');
    if (name.toLowerCase() === 'users') return session.tokenSids.includes('S-1-5-32-545');
    // A named local account/group: resolve through the server SAM
    // projection in os.security principals when available.
    const principals = server.getExtensionState<{
      principals?: Array<{ name: string; sid: string }>;
    }>('os.security')?.principals ?? [];
    const found = principals.find(p => p.name.toLowerCase() === name.toLowerCase());
    if (found) return session.tokenSids.includes(found.sid);
    return session.clientUserName.split('\\').pop()?.toLowerCase() === name.toLowerCase();
  }

  /** NTFS check through the host SRM. A node without a DACL inherits
   *  the lab default (allow); seeded lab folders carry explicit DACLs. */
  private ntfsAllows(node: FsNode, session: SmbServerSession, mask: number): boolean {
    const aces = node.security?.aces;
    if (!aces) return true;
    const decision = srmAccessCheck(
      {
        userSid: session.userSid,
        groups: session.tokenSids
          .filter(sid => sid !== session.userSid)
          .map(sid => ({ sid, attributes: 0x7 })),
        integrityRid: 0x2000
      },
      {
        ownerSid: node.security?.owner ?? null,
        dacl: aces.map(ace => ({
          sid: ace.sid,
          type: ace.type.toLowerCase() === 'deny' ? 'deny' as const : 'allow' as const,
          mask: aceMask(ace),
          inheritOnly: !!ace.inheritOnly
        }))
      },
      mask
    );
    return decision.granted;
  }

  private touchFs(server: MachineKernel): void {
    const fs = server.getExtensionState('os.fs');
    if (fs) server.setExtensionState('os.fs', fs);
  }

  /** Effective audit mode for a subcategory GUID, or undefined when
   *  neither the subcategory nor its legacy category is configured. */
  private auditMode(server: MachineKernel, subGuid: string, legacy: string): number | undefined {
    const events = server.getExtensionState<{
      auditPolicy?: Record<string, number>;
      auditSubcategories?: Record<string, number>;
    }>('os.events');
    if (!events) return undefined;
    if (events.auditSubcategories && subGuid in events.auditSubcategories) {
      return Number(events.auditSubcategories[subGuid]) & 3;
    }
    if (events.auditPolicy && legacy in events.auditPolicy) {
      return Number(events.auditPolicy[legacy]) & 3;
    }
    return undefined;
  }

  private pushSecurityEvent(server: MachineKernel, entry: Record<string, unknown>): void {
    const events = server.getExtensionState<{
      nextRecord?: number;
      logs?: Record<string, Array<Record<string, unknown>>>;
    }>('os.events');
    if (!events?.logs) return;
    events.logs.Security = events.logs.Security ?? [];
    events.logs.Security.push({
      record: events.nextRecord ?? events.logs.Security.length + 1,
      source: 'Microsoft-Windows-Security-Auditing',
      time: new Date().toISOString(),
      user: 'N/A',
      computer: server.identity.computerName,
      ...entry
    });
    events.nextRecord = (events.nextRecord ?? events.logs.Security.length) + 1;
    server.setExtensionState('os.events', events);
  }

  /** 4776 Credential Validation on the validating server (Lab 33):
   *  NTLM session setup validates against the local SAM, so the event
   *  belongs here, gated by the Credential Validation subcategory. */
  private writeCredentialValidation(
    server: MachineKernel,
    username: string,
    clientName: string,
    status: string
  ): void {
    const mode = this.auditMode(server,
      '0CCE923F-69AE-11D9-BED3-505054503030', 'AuditAccountLogon');
    if (mode === undefined) return;
    const success = status === '0x0';
    if ((mode & (success ? 1 : 2)) === 0) return;
    const serverName = server.identity.computerName;
    const data = {
      PackageName: 'MICROSOFT_AUTHENTICATION_PACKAGE_V1_0',
      TargetUserName: username,
      Workstation: clientName,
      Status: status,
      SubStatus: status,
      TargetDomainName: serverName,
      CallerComputerName: clientName
    };
    this.pushSecurityEvent(server, {
      id: 4776,
      level: success ? 'Audit Success' : 'Audit Failure',
      task: 'Credential Validation',
      message: `The computer attempted to validate the credentials for an account.\n\nAuthentication Package:\t${data.PackageName}\n\nLogon Account:\t\t${username}\n\nSource Workstation:\t${clientName}\n\nError Code:\t\t${status}`,
      data
    });
  }

  /** 4634 when an SMB network logon session closes (Logoff subcategory). */
  private writeLogoffEvent(server: MachineKernel, session: SmbServerSession): void {
    const mode = this.auditMode(server,
      '0CCE9216-69AE-11D9-BED3-505054503030', 'AuditLogonEvents');
    if (mode === undefined || (mode & 1) === 0) return;
    const serverName = server.identity.computerName;
    const userName = session.clientUserName.split('\\').pop() ?? session.clientUserName;
    const data = {
      TargetUserSid: session.userSid,
      TargetUserName: userName,
      TargetDomainName: serverName,
      TargetLogonId: session.logonId,
      LogonType: '3'
    };
    this.pushSecurityEvent(server, {
      id: 4634,
      level: 'Audit Success',
      task: 'Logoff',
      message: `An account was logged off.\n\nSubject:\n\tSecurity ID:\t\t${session.userSid}\n\tAccount Name:\t\t${userName}\n\tAccount Domain:\t\t${serverName}\n\tLogon ID:\t\t${session.logonId}\n\nLogon Information:\n\tLogon Type:\t\t3 (Network)`,
      data
    });
  }

  /** 4624/4625 in the server Security log when audit policy enables
   *  Logon auditing (legacy category or advanced subcategory), with
   *  structured EventData matching the message. */
  private writeLogonEvent(
    server: MachineKernel,
    eventId: 4624 | 4625,
    username: string,
    clientName: string,
    clientAddress: string,
    logonId: string | null,
    principalSid: string | null = null,
    failure: LogonFailureStatus = logonFailureStatus('INVALID_CREDENTIALS')
  ): void {
    const mode = this.auditMode(server,
      '0CCE9215-69AE-11D9-BED3-505054503030', 'AuditLogonEvents');
    if (mode === undefined) return; // not configured: guest default is no auditing
    const bit = eventId === 4625 ? 2 : 1;
    if ((mode & bit) === 0) return;
    const serverName = server.identity.computerName;
    const success = eventId === 4624;
    const { status, subStatus, failureReason } = failure;
    const data = {
      SubjectUserSid: 'S-1-5-18',
      SubjectUserName: `${serverName}$`,
      SubjectDomainName: 'WORKGROUP',
      SubjectLogonId: '0x3e7',
      TargetUserSid: success ? (principalSid ?? 'S-1-0-0') : 'S-1-0-0',
      TargetUserName: username,
      TargetDomainName: serverName,
      TargetLogonId: success ? (logonId ?? '0x0') : '0x0',
      LogonType: '3',
      LogonProcessName: 'NtLmSsp',
      AuthenticationPackageName: 'NTLM',
      WorkstationName: clientName,
      LogonGuid: '{00000000-0000-0000-0000-000000000000}',
      TransmittedServices: '-',
      LmPackageName: 'NTLM V2',
      KeyLength: success ? '128' : '0',
      ProcessId: '0x4',
      ProcessName: 'C:\\Windows\\System32\\svchost.exe',
      IpAddress: clientAddress,
      IpPort: '-',
      ImpersonationLevel: '%%1833',
      RestrictedAdminMode: '-',
      TargetOutboundUserName: '-',
      TargetOutboundDomainName: '-',
      VirtualAccount: '%%1843',
      TargetLinkedLogonId: '0x0',
      ElevatedToken: '%%1843',
      Status: success ? '0x0' : status,
      SubStatus: success ? '0x0' : subStatus,
      FailureReason: success ? '-' : failureReason
    };
    const message = success
      ? `An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\t${serverName}$\n\tAccount Domain:\t\tWORKGROUP\n\tLogon ID:\t\t0x3E7\n\nLogon Information:\n\tLogon Type:\t\t3\n\tRestricted Admin Mode:\t-\n\tVirtual Account:\t\tNo\n\tElevated Token:\t\tNo\n\nNew Logon:\n\tSecurity ID:\t\t${data.TargetUserSid}\n\tAccount Name:\t\t${username}\n\tAccount Domain:\t\t${serverName}\n\tLogon ID:\t\t${logonId ?? '-'}\n\tLogon GUID:\t\t{00000000-0000-0000-0000-000000000000}\n\nProcess Information:\n\tProcess ID:\t\t0x4\n\tProcess Name:\t\t${data.ProcessName}\n\nNetwork Information:\n\tWorkstation Name:\t${clientName}\n\tSource Network Address:\t${clientAddress}\n\tSource Port:\t\t-\n\nDetailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM\n\tTransited Services:\t-\n\tPackage Name (NTLM only):\tNTLM V2\n\tKey Length:\t\t128`
      : `An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tS-1-5-18\n\tAccount Name:\t\t${serverName}$\n\tAccount Domain:\t\tWORKGROUP\n\tLogon ID:\t\t0x3E7\n\nLogon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tS-1-0-0\n\tAccount Name:\t\t${username}\n\tAccount Domain:\t\t${serverName}\n\nFailure Information:\n\tFailure Reason:\t\t${failureReason}\n\tStatus:\t\t\t${status}\n\tSub Status:\t\t${subStatus}\n\nProcess Information:\n\tCaller Process ID:\t0x0\n\tCaller Process Name:\t-\n\nNetwork Information:\n\tWorkstation Name:\t${clientName}\n\tSource Network Address:\t${clientAddress}\n\tSource Port:\t\t-\n\nDetailed Authentication Information:\n\tLogon Process:\t\tNtLmSsp\n\tAuthentication Package:\tNTLM\n\tTransited Services:\t-\n\tPackage Name (NTLM only):\tNTLM V2\n\tKey Length:\t\t0`;
    this.pushSecurityEvent(server, {
      id: eventId,
      level: success ? 'Audit Success' : 'Audit Failure',
      task: 'Logon',
      message,
      data
    });
  }

  /** 4672 Special Logon for a network logon whose token actually
   *  holds sensitive privileges (Audit Special Logon subcategory,
   *  success only; legacy AuditLogonEvents success also enables it,
   *  matching the guest gate). The privilege list is read from the
   *  issued token, so a Remote-UAC-filtered local administrator —
   *  Administrators deny-only, no administrator privileges in the
   *  token — produces no 4672, while the built-in Administrator, a
   *  Backup Operators member, or an unfiltered admin does. Subject
   *  is the new logon itself; SubjectLogonId correlates with the
   *  4624 TargetLogonId. 4672 carries no logon type or source
   *  address on Windows, so none is invented here. */
  private writeSpecialLogonEvent(
    server: MachineKernel,
    username: string,
    principalSid: string,
    logon: { logonId: string; tokenId: string }
  ): void {
    const mode = this.auditMode(server,
      '0CCE921B-69AE-11D9-BED3-505054503030', 'AuditLogonEvents');
    if (mode === undefined || (mode & 1) === 0) return;
    const scope = { labId: this.labId, machineId: server.id };
    let privileges: string[];
    try {
      const handle = this.lsass.tokens.openTrusted(
        scope, logon.tokenId, TokenAccess.TOKEN_QUERY);
      try {
        privileges = sensitivePrivilegesOf(
          this.lsass.tokens.query(scope, handle).privileges.map(p => p.name));
      } finally {
        this.lsass.tokens.close(scope, handle);
      }
    } catch {
      return; // token unreadable: never fabricate a privilege list
    }
    if (!privileges.length) return;
    const serverName = server.identity.computerName;
    const privilegeList = privileges.join('\n\t\t\t');
    const data = {
      SubjectUserSid: principalSid,
      SubjectUserName: username,
      SubjectDomainName: serverName,
      SubjectLogonId: logon.logonId,
      PrivilegeList: privilegeList
    };
    this.pushSecurityEvent(server, {
      id: 4672,
      level: 'Audit Success',
      task: 'Special Logon',
      message: `Special privileges assigned to new logon.\n\nSubject:\n\tSecurity ID:\t\t${principalSid}\n\tAccount Name:\t\t${username}\n\tAccount Domain:\t\t${serverName}\n\tLogon ID:\t\t${logon.logonId}\n\nPrivileges:\t\t${privilegeList}`,
      data
    });
  }
}
