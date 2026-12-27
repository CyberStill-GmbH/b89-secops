/**
 * Credenciales de los agentes en AWS Secrets Manager (N21, docs/soc-learning/36 §Registro).
 *
 * Mismo almacén y formato que ya usaban Grok, Duet y Dot: `b89-secops/agent-gateway/<agente>` con
 * `{"client_id":"…","client_secret":"…"}`. El API escribe con el rol de instancia de EC2 (cadena de
 * credenciales por defecto del SDK v3, sin claves estáticas). Nunca lee el valor: solo crea, pone
 * una versión nueva (AWSCURRENT), la deshace si B89 no pudo guardar el hash y, al borrar una cuenta,
 * agenda la eliminación con ventana de recuperación.
 *
 * Permisos del rol (infra/aws-poweruser/iam/agent-gateway-secrets-policy.json):
 * `secretsmanager:CreateSecret`, `PutSecretValue`, `DescribeSecret`, `TagResource`,
 * `UpdateSecretVersionStage` y `DeleteSecret` sobre
 * `arn:aws:secretsmanager:us-east-1:<cuenta>:secret:b89-secops/agent-gateway/*`.
 */

import type { SecretsManagerClient } from '@aws-sdk/client-secrets-manager';

export interface AgentSecretWrite {
  readonly name: string;
  readonly agentId: string;
  readonly clientSecret: string;
}

export interface AgentSecretWriteResult {
  readonly arn: string;
  readonly versionId: string;
  /** Versión AWSCURRENT anterior (para deshacer); ausente si el secreto se creó ahora. */
  readonly previousVersionId?: string;
  readonly created: boolean;
}

export interface AgentSecretVault {
  /** Crea el secreto o pone una versión nueva como AWSCURRENT. Lanza si no se pudo. */
  put(input: AgentSecretWrite): Promise<AgentSecretWriteResult>;
  /** Devuelve AWSCURRENT a la versión anterior (B89 no pudo guardar el hash nuevo). */
  rollback(name: string, written: AgentSecretWriteResult): Promise<void>;
  /** Cuenta borrada: marca y agenda la eliminación con ventana de recuperación. */
  retire(name: string, recoveryWindowDays: number): Promise<void>;
}

export class AgentSecretVaultError extends Error {
  public constructor(
    public readonly code: 'SECRET_STORE_UNAVAILABLE' | 'SECRET_STORE_DENIED',
    /** Nombre del error de AWS (sin mensaje: puede traer ARN o detalle interno). */
    public readonly awsError: string,
  ) {
    super(code);
    this.name = 'AgentSecretVaultError';
  }
}

const TAGS = (agentId: string) => [
  { Key: 'b89:managed-by', Value: 'b89-api' },
  { Key: 'b89:component', Value: 'agent-gateway' },
  { Key: 'b89:agent', Value: agentId },
];

function vaultError(error: unknown): AgentSecretVaultError {
  const name = (error as { name?: unknown } | null)?.name;
  const awsError = typeof name === 'string' ? name.slice(0, 80) : 'UnknownError';
  const denied = /AccessDenied|UnauthorizedOperation|ExpiredToken|CredentialsProvider/u.test(awsError);
  return new AgentSecretVaultError(denied ? 'SECRET_STORE_DENIED' : 'SECRET_STORE_UNAVAILABLE', awsError);
}

const secretString = (input: AgentSecretWrite) =>
  JSON.stringify({ client_id: input.agentId, client_secret: input.clientSecret });

/** Implementación con el SDK v3 (`@aws-sdk/client-secrets-manager`). */
export class AwsAgentSecretVault implements AgentSecretVault {
  private clientPromise: Promise<SecretsManagerClient> | undefined;

  public constructor(
    private readonly region: string,
    private readonly sdk: () => Promise<typeof import('@aws-sdk/client-secrets-manager')> = () =>
      import('@aws-sdk/client-secrets-manager'),
  ) {}

  private async client() {
    const sdk = await this.sdk();
    this.clientPromise ??= Promise.resolve(
      new sdk.SecretsManagerClient({ region: this.region, maxAttempts: 3 }),
    );
    return { sdk, client: await this.clientPromise };
  }

  public async put(input: AgentSecretWrite): Promise<AgentSecretWriteResult> {
    try {
      const { sdk, client } = await this.client();
      let previousVersionId: string | undefined;
      let exists = true;
      try {
        const described = await client.send(new sdk.DescribeSecretCommand({ SecretId: input.name }));
        if (described.DeletedDate) throw new AgentSecretVaultError('SECRET_STORE_UNAVAILABLE', 'SecretScheduledForDeletion');
        previousVersionId = Object.entries(described.VersionIdsToStages ?? {}).find(([, stages]) =>
          stages?.includes('AWSCURRENT'),
        )?.[0];
      } catch (error) {
        if (error instanceof AgentSecretVaultError) throw error;
        if ((error as { name?: string }).name !== 'ResourceNotFoundException') throw error;
        exists = false;
      }
      if (!exists) {
        const created = await client.send(
          new sdk.CreateSecretCommand({
            Name: input.name,
            Description: `Credencial de la pasarela MCP de B89 para ${input.agentId} (gestionada por la consola).`,
            SecretString: secretString(input),
            Tags: TAGS(input.agentId),
          }),
        );
        return { arn: created.ARN ?? input.name, versionId: created.VersionId ?? '', created: true };
      }
      const put = await client.send(
        new sdk.PutSecretValueCommand({ SecretId: input.name, SecretString: secretString(input) }),
      );
      return {
        arn: put.ARN ?? input.name,
        versionId: put.VersionId ?? '',
        ...(previousVersionId ? { previousVersionId } : {}),
        created: false,
      };
    } catch (error) {
      throw error instanceof AgentSecretVaultError ? error : vaultError(error);
    }
  }

  public async rollback(name: string, written: AgentSecretWriteResult): Promise<void> {
    try {
      const { sdk, client } = await this.client();
      if (written.created) {
        // Recién creado: sin versión previa a la que volver; se agenda su eliminación.
        await client.send(new sdk.DeleteSecretCommand({ SecretId: name, RecoveryWindowInDays: 7 }));
        return;
      }
      if (!written.previousVersionId || !written.versionId) return;
      await client.send(
        new sdk.UpdateSecretVersionStageCommand({
          SecretId: name,
          VersionStage: 'AWSCURRENT',
          MoveToVersionId: written.previousVersionId,
          RemoveFromVersionId: written.versionId,
        }),
      );
    } catch (error) {
      throw vaultError(error);
    }
  }

  public async retire(name: string, recoveryWindowDays: number): Promise<void> {
    try {
      const { sdk, client } = await this.client();
      await client.send(
        new sdk.TagResourceCommand({
          SecretId: name,
          Tags: [{ Key: 'b89:status', Value: 'retired' }],
        }),
      );
      await client.send(
        new sdk.DeleteSecretCommand({ SecretId: name, RecoveryWindowInDays: recoveryWindowDays }),
      );
    } catch (error) {
      throw vaultError(error);
    }
  }
}

/** Sin Secrets Manager configurado: crear y rotar fallan cerrados. */
export class UnavailableAgentSecretVault implements AgentSecretVault {
  public async put(): Promise<AgentSecretWriteResult> {
    throw new AgentSecretVaultError('SECRET_STORE_UNAVAILABLE', 'NotConfigured');
  }

  public async rollback(): Promise<void> {
    throw new AgentSecretVaultError('SECRET_STORE_UNAVAILABLE', 'NotConfigured');
  }

  public async retire(): Promise<void> {
    throw new AgentSecretVaultError('SECRET_STORE_UNAVAILABLE', 'NotConfigured');
  }
}
