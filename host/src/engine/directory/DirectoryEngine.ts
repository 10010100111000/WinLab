import type { LabRepository } from '../../storage/LabRepository';
import { SecretVault } from '../../storage/SecretVault';
import { DirectoryEngineRequestSchema } from './schemas';
import type { DirectoryAuthContext } from './DirectoryAuthenticationEngine';
import { isDirectoryAuthContextCurrent } from './session-validation';
import { readDirectoryTopology } from './DirectoryDomain';
import { failure, type DirectoryEngineResult } from './DirectoryResult';
import type { DirectoryExecutionContext } from './DirectoryCore';
import { executeForestOperation } from './DirectoryForestService';
import { executeGpoMutation, executeGpoRead } from './DirectoryGpoService';
import { executeSecurityOperation, executeSecurityRead } from './DirectorySecurityService';
import { executeObjectMutation, executeObjectRead } from './DirectoryObjectCrudService';

export type {
  DirectoryEngineError,
  DirectoryEngineErrorCode,
  DirectoryEngineResult
} from './DirectoryResult';

export {
  checkDirectoryObjectAccess,
  synchronizeDirectoryUsn
} from './DirectoryCore';

export {
  stageDomainJoinAccount,
  disableDomainJoinMachineAccount,
  rotateDomainJoinMachineTrust,
  enableDomainJoinMachineAccount,
  markDomainJoinSecureChannelEstablished
} from './DirectoryMachineTrustService';

/**
 * Authoritative AD Directory Engine entry point.
 *
 * Validates requests against DirectoryEngineRequestSchema and dispatches
 * operations to cohesive domain services (Forest, GPO, Security, Object CRUD).
 */
export class DirectoryEngine {
  constructor(
    private readonly repository: LabRepository,
    private readonly secretVault: SecretVault = new SecretVault(),
    private readonly now: () => number = () => Date.now()
  ) {}

  async execute(
    labId: string,
    callerMachineId: string,
    runtimeId: string,
    operation: string,
    argumentsValue: unknown,
    correlationId: string = crypto.randomUUID(),
    authContext?: DirectoryAuthContext
  ): Promise<DirectoryEngineResult<unknown>> {
    const args = argumentsValue && typeof argumentsValue === 'object' && !Array.isArray(argumentsValue)
      ? argumentsValue as Record<string, unknown>
      : {};
    const parsed = DirectoryEngineRequestSchema.safeParse({ operation, arguments: args });
    if (!parsed.success) {
      return failure('DIRECTORY_INVALID_REQUEST', 'The Directory Engine request failed schema validation.', {
        issues: parsed.error.issues.map(issue => ({ path: issue.path, message: issue.message }))
      });
    }

    const ctx: DirectoryExecutionContext = {
      repository: this.repository,
      secretVault: this.secretVault,
      now: this.now,
      labId,
      callerMachineId,
      runtimeId,
      correlationId,
      authContext
    };
    const request = parsed.data;

    // 1. Stateful domain services (mutations, preflights, access/audit checks, replication)
    const mutationResult =
      await executeForestOperation(ctx, request)
      ?? await executeSecurityOperation(ctx, request)
      ?? await executeGpoMutation(ctx, request)
      ?? await executeObjectMutation(ctx, request);
    if (mutationResult) return mutationResult;

    // 2. Read-only directory queries
    try {
      const lab = await this.repository.getLab(labId);
      if (!lab.blueprint.machines[callerMachineId]) {
        return failure('DIRECTORY_MACHINE_NOT_FOUND', 'The caller Machine does not exist in this Lab.');
      }
      if (authContext && !isDirectoryAuthContextCurrent(lab, authContext, callerMachineId, runtimeId, this.now())) {
        return failure('DIRECTORY_NOT_AUTHORIZED', 'The Host Authentication Context is invalid or expired.');
      }

      switch (request.operation) {
        case 'forest.get':
        case 'domain.get':
        case 'domain.list':
        case 'partition.list':
        case 'dc.list':
        case 'replica.list':
          return readDirectoryTopology(lab.runtimeState, request);
        default:
          break;
      }

      const readResult =
        await executeGpoRead(ctx, lab, request)
        ?? executeSecurityRead(ctx, lab, request)
        ?? executeObjectRead(ctx, lab, request);
      if (readResult) return readResult;

      return failure('DIRECTORY_NOT_SUPPORTED', `Unsupported Directory Engine operation "${request.operation}".`);
    } catch (cause) {
      return failure(
        'DIRECTORY_PERSISTENCE_FAILED',
        cause instanceof Error ? cause.message : 'The Directory Engine read failed.'
      );
    }
  }
}
