/**
 * Módulo del BFF. El runtime se construye fuera y se inyecta: el composition root
 * decide qué adapters usa cada perfil, y los controladores no conocen ninguno.
 */

import { Module, type DynamicModule } from '@nestjs/common';

import { AdminRoleGrantsController } from './admin-role-grants.controller.js';
import { AdminSessionsController } from './admin-sessions.controller.js';
import { ChangesController } from './changes.controller.js';
import { EventsController } from './events.controller.js';
import { SourcesHealthController } from './sources-health.controller.js';
import { AdminUsersController } from './admin-users.controller.js';
import { MePushController } from './me-push.controller.js';
import { IncidentWorkController } from './incident-work.controller.js';
import { AuditController } from './audit.controller.js';
import { AuthController } from './auth.controller.js';
import { AssistantController } from '../assistant/assistant.controller.js';
import { AssistantMcpController } from '../assistant/mcp.controller.js';
import { AiInvestigationsController } from '../assistant/ai-investigations.controller.js';
import { CaseFieldsController } from '../assistant/case-fields.controller.js';
import { CorrelatorController } from './correlator.controller.js';
import { LearningController } from './learning.controller.js';
import { RiskController } from './risk.controller.js';
import { LocalAuthController } from './local-auth.controller.js';
import { NotificationChannelsController } from './notification-channels.controller.js';
import { DlpPolicyController } from './dlp-policy.controller.js';
import { DlpPackagesController } from './dlp-packages.controller.js';
import { AllowlistController } from './allowlist.controller.js';
import { CloudflareIpReviewController } from './cloudflare-ip-review.controller.js';
import { CloudflareBlocksController } from './cloudflare-blocks.controller.js';
import {
  CloudflareNightContainmentController,
  CLOUDFLARE_NIGHT_CONTAINMENT,
} from './cloudflare-night-containment.controller.js';
import { CloudflareNightContainmentViewController } from './cloudflare-night-containment-view.controller.js';
import { OperationsController } from './operations.controller.js';
import { SocController } from './soc.controller.js';
import { WazuhPushController } from './wazuh-push.controller.js';
import { SECOPS_RUNTIME } from './tokens.js';
import type { SecOpsRuntime } from '../runtime/secops-runtime.js';
import { AgentGateway } from '../agents/agent-gateway.js';
import { AGENT_GATEWAY, AgentMcpController } from '../agents/agent-mcp.controller.js';
import { AgentAccountsController } from '../agents/agent-accounts.controller.js';

@Module({})
export class SocModule {
  public static compose(runtime: SecOpsRuntime): DynamicModule {
    // N17: la configuración la valida el arranque (bootstrap) y es fail-closed.
    const agentGateway = runtime.agentGateway;
    return {
      module: SocModule,
      controllers: [
        AuthController,
        SocController,
        AuditController,
        // Antes que OperationsController: `notifications/channels` no debe caer en `notifications/:id`.
        NotificationChannelsController,
        DlpPolicyController,
        DlpPackagesController,
        AllowlistController,
        CloudflareIpReviewController,
        CloudflareBlocksController,
        CloudflareNightContainmentViewController,
        OperationsController,
        AdminSessionsController,
        IncidentWorkController,
        ChangesController,
        EventsController,
        SourcesHealthController,
        AdminUsersController,
        AdminRoleGrantsController,
        AgentAccountsController,
        MePushController,
        AssistantController,
        AssistantMcpController,
        AiInvestigationsController,
        CaseFieldsController,
        CorrelatorController,
        LearningController,
        RiskController,
        ...(agentGateway.enabled ? [AgentMcpController] : []),
        ...(runtime.canAcceptWazuhPush ? [WazuhPushController] : []),
        ...(runtime.cloudflareNightContainment ? [CloudflareNightContainmentController] : []),
        // Las rutas del emisor local solo se registran cuando ese emisor existe.
        ...(runtime.isLocalIdentity ? [LocalAuthController] : []),
      ],
      providers: [
        { provide: SECOPS_RUNTIME, useValue: runtime },
        ...(agentGateway.enabled
          ? [{ provide: AGENT_GATEWAY, useValue: new AgentGateway(agentGateway, runtime) }]
          : []),
        ...(runtime.cloudflareNightContainment
          ? [
              {
                provide: CLOUDFLARE_NIGHT_CONTAINMENT,
                useValue: runtime.cloudflareNightContainment,
              },
            ]
          : []),
      ],
    };
  }
}
