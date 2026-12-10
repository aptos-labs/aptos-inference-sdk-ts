// OpenClaw publishes no types for this entry point. These are the parts the plugin uses, from OpenClaw 2026.12.4.
declare module "openclaw/plugin-sdk/provider-entry" {
  export interface PluginLogger {
    info(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  }

  export interface PluginLifecycle {
    onDispose?(dispose: () => void | Promise<void>): () => void;
    registerRuntimeLifecycle(lifecycle: { id: string; description?: string; dispose?: () => void | Promise<void> }): void;
  }

  export interface OpenClawPluginApi {
    readonly pluginConfig?: Record<string, unknown>;
    readonly logger: PluginLogger;
    readonly lifecycle: PluginLifecycle;
  }

  export interface PrepareRuntimeAuthContext {
    env: NodeJS.ProcessEnv;
    /** The router API key that OpenClaw resolved from the environment, an auth profile or the config. */
    apiKey: string;
    provider: string;
    config?: unknown;
    modelId?: string;
    capability?: "chat" | "decision";
  }

  export interface PreparedRuntimeAuth {
    apiKey: string;
    baseUrl?: string;
  }

  export interface ProviderDefinition {
    id?: string;
    label: string;
    docsPath: string;
    catalog: Record<string, never>;
    prepareRuntimeAuthV2(ctx: PrepareRuntimeAuthContext): Promise<PreparedRuntimeAuth>;
  }

  export function defineSingleProviderPluginEntry(options: {
    id: string;
    name: string;
    description: string;
    manifest: unknown;
    provider: (api: OpenClawPluginApi) => ProviderDefinition;
  }): unknown;
}
