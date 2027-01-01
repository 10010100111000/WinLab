import type { LabPackageSpec } from '../schema';

/**
 * Lightweight lab catalog: id/title only, so the first-screen bundle
 * does not carry every preset + lesson docHtml. Each preset (with its
 * generated doc sections) is a separate chunk loaded on selection
 * via dynamic import; checkers likewise load on first check
 * (see builtinPlugins lazy check handlers).
 */
export interface LabCatalogEntry {
  id: string;
  title: string;
  load: () => Promise<LabPackageSpec>;
}

export const LAB_CATALOG: readonly LabCatalogEntry[] = [
  { id: 'windows-users-groups', title: 'Lab 01：Windows 用户与组', load: () => import('./windows-users-groups').then(m => m.WINDOWS_USERS_GROUPS_LAB) },
  { id: 'windows-sid', title: 'Lab 02：Windows 安全标识符（SID）', load: () => import('./windows-sid').then(m => m.WINDOWS_SID_LAB) },
  { id: 'windows-filesystem', title: 'Lab 03：Windows 文件系统', load: () => import('./windows-filesystem').then(m => m.WINDOWS_FILESYSTEM_LAB) },
  { id: 'windows-access', title: 'Lab 04：Windows 文件访问权限', load: () => import('./windows-access').then(m => m.WINDOWS_ACCESS_LAB) },
  { id: 'windows-processes', title: 'Lab 05：Windows 进程', load: () => import('./windows-processes').then(m => m.WINDOWS_PROCESSES_LAB) },
  { id: 'windows-uac', title: 'Lab 06：用户账户控制（UAC）', load: () => import('./windows-uac').then(m => m.WINDOWS_UAC_LAB) },
  { id: 'windows-services', title: 'Lab 07：Windows 服务', load: () => import('./windows-services').then(m => m.WINDOWS_SERVICES_LAB) },
  { id: 'windows-registry', title: 'Lab 08：Windows 注册表', load: () => import('./windows-registry').then(m => m.WINDOWS_REGISTRY_LAB) },
  { id: 'windows-scheduled-tasks', title: 'Lab 09：Windows 计划任务', load: () => import('./windows-scheduled-tasks').then(m => m.WINDOWS_SCHEDULED_TASKS_LAB) },
  { id: 'windows-environment', title: 'Lab 10：Windows 环境变量', load: () => import('./windows-environment').then(m => m.WINDOWS_ENVIRONMENT_LAB) },
  { id: 'windows-system-info', title: 'Lab 12：Windows 系统信息', load: () => import('./windows-system-info').then(m => m.WINDOWS_SYSTEM_INFO_LAB) },
  { id: 'windows-token', title: 'Lab 13：Windows 访问令牌', load: () => import('./windows-token').then(m => m.WINDOWS_TOKEN_LAB) },
  { id: 'windows-privileges', title: 'Lab 14：Windows 特权（Privileges）', load: () => import('./windows-privileges').then(m => m.WINDOWS_PRIVILEGES_LAB) },
  { id: 'windows-security-descriptor', title: 'Lab 15：Windows 安全描述符（Security Descriptor）', load: () => import('./windows-security-descriptor').then(m => m.WINDOWS_SECURITY_DESCRIPTOR_LAB) },
  { id: 'windows-dacl', title: 'Lab 16：自主访问控制列表（DACL）', load: () => import('./windows-dacl').then(m => m.WINDOWS_DACL_LAB) },
  { id: 'windows-sacl', title: 'Lab 17：系统访问控制列表（SACL）', load: () => import('./windows-sacl').then(m => m.WINDOWS_SACL_LAB) },
  { id: 'windows-inheritance', title: 'Lab 18：Windows 权限继承（Inheritance）', load: () => import('./windows-inheritance').then(m => m.WINDOWS_INHERITANCE_LAB) },
  { id: 'windows-mic', title: 'Lab 19：Windows 强制完整性控制（MIC）', load: () => import('./windows-mic').then(m => m.WINDOWS_MIC_LAB) },
  { id: 'windows-sam', title: 'Lab 20：SAM 安全账户管理器', load: () => import('./windows-sam').then(m => m.WINDOWS_SAM_LAB) },
  { id: 'windows-lsa', title: 'Lab 21：LSA 与 LSASS', load: () => import('./windows-lsa').then(m => m.WINDOWS_LSA_LAB) },
  { id: 'windows-logon-types', title: 'Lab 22：Windows 登录类型（Logon Types）', load: () => import('./windows-logon-types').then(m => m.WINDOWS_LOGON_TYPES_LAB) },
  { id: 'windows-logon-session', title: 'Lab 23：Windows 登录会话（Logon Session）', load: () => import('./windows-logon-session').then(m => m.WINDOWS_LOGON_SESSION_LAB) },
  { id: 'windows-impersonation', title: 'Lab 24：Windows 身份模拟（Impersonation）', load: () => import('./windows-impersonation').then(m => m.WINDOWS_IMPERSONATION_LAB) },
  { id: 'windows-network', title: 'Lab 25：Windows 网络配置', load: () => import('./windows-network').then(m => m.WINDOWS_NETWORK_LAB) },
  { id: 'windows-smb', title: 'Lab 26：SMB 协议与文件共享', load: () => import('./windows-smb').then(m => m.WINDOWS_SMB_LAB) },
  { id: 'windows-share-ntfs', title: 'Lab 27：共享权限与 NTFS 权限', load: () => import('./windows-share-ntfs').then(m => m.WINDOWS_SHARE_NTFS_LAB) },
  { id: 'windows-rpc', title: 'Lab 28：RPC 远程过程调用', load: () => import('./windows-rpc').then(m => m.WINDOWS_RPC_LAB) },
  { id: 'windows-rdp', title: 'Lab 29：RDP 远程桌面', load: () => import('./windows-rdp').then(m => m.WINDOWS_RDP_LAB) },
  { id: 'windows-winrm', title: 'Lab 30：WinRM 与 PowerShell Remoting', load: () => import('./windows-winrm').then(m => m.WINDOWS_WINRM_LAB) },
  { id: 'windows-event-viewer', title: 'Lab 31：Windows 事件查看器', load: () => import('./windows-event-viewer').then(m => m.WINDOWS_EVENT_VIEWER_LAB) },
  { id: 'windows-audit-policy', title: 'Lab 32：Windows 审核策略', load: () => import('./windows-audit-policy').then(m => m.WINDOWS_AUDIT_POLICY_LAB) },
  { id: 'windows-logon-audit', title: 'Lab 33：Windows 登录审计', load: () => import('./windows-logon-audit').then(m => m.WINDOWS_LOGON_AUDIT_LAB) },
  { id: 'windows-process-audit', title: 'Lab 34：Windows 进程创建审计', load: () => import('./windows-process-audit').then(m => m.WINDOWS_PROCESS_AUDIT_LAB) },
  { id: 'windows-powershell-logging', title: 'Lab 35：PowerShell 日志与脚本执行审计', load: () => import('./windows-powershell-logging').then(m => m.WINDOWS_POWERSHELL_LOGGING_LAB) },
];

export const DEFAULT_LAB_ID = 'windows-users-groups';

export function resolveLabCatalogEntry(id: string | null | undefined): LabCatalogEntry {
  return LAB_CATALOG.find(entry => entry.id === id)
    || LAB_CATALOG.find(entry => entry.id === DEFAULT_LAB_ID)!;
}

export function loadLabPreset(id: string | null | undefined): Promise<LabPackageSpec> {
  return resolveLabCatalogEntry(id).load();
}

export function labPresetIdFromUrl(search: string): string | null {
  try {
    return new URLSearchParams(search).get('lab');
  } catch {
    return null;
  }
}
