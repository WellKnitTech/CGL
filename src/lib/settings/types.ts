/**
 * Client-safe settings shapes.
 *
 * Secrets appear here only as `{ set: boolean }` — values live server-side in
 * the settings store (mode 0600) and must never reach the browser.
 */

export type SecretState = { set: boolean };

export type IrisSettings = {
  baseUrl: string;
  caseId: string;
  apiKey: SecretState;
};

export type EnrichmentSettings = {
  virustotalApiKey: SecretState;
  mispUrl: string;
  mispAuthKey: SecretState;
};

/**
 * Model backends. A fixed preset list keeps the GUI predictable; every entry is
 * an OpenAI-compatible or native endpoint the future model gateway can front.
 */
export type ProviderId =
  | "anthropic"
  | "openai"
  | "azure-foundry"
  | "nous"
  | "deepseek"
  | "groq"
  | "ollama"
  | "custom";

export const PROVIDERS: { id: ProviderId; label: string; hint: string; defaultBaseUrl: string }[] = [
  { id: "anthropic", label: "Anthropic (Claude)", hint: "Native Messages API.", defaultBaseUrl: "https://api.anthropic.com" },
  { id: "openai", label: "OpenAI", hint: "Platform API key.", defaultBaseUrl: "https://api.openai.com/v1" },
  {
    id: "azure-foundry",
    label: "Azure AI Foundry",
    hint: "Endpoint from the Foundry portal (e.g. https://<resource>.services.ai.azure.com).",
    defaultBaseUrl: "",
  },
  {
    id: "nous",
    label: "Nous Research",
    hint: "Hermes/Forge inference endpoint from your Nous account.",
    defaultBaseUrl: "",
  },
  { id: "deepseek", label: "DeepSeek", hint: "Platform API key.", defaultBaseUrl: "https://api.deepseek.com" },
  { id: "groq", label: "Groq", hint: "Fast inference API.", defaultBaseUrl: "https://api.groq.com/openai/v1" },
  {
    id: "ollama",
    label: "Ollama (local)",
    hint: "Local models; preferred for sensitive cases. No key required.",
    defaultBaseUrl: "http://127.0.0.1:11434",
  },
  {
    id: "custom",
    label: "Custom (OpenAI-compatible)",
    hint: "Any OpenAI-compatible endpoint — vLLM, LM Studio, a lab gateway.",
    defaultBaseUrl: "",
  },
];

export type ModelProviderView = { baseUrl: string; apiKey: SecretState; enabled: boolean };

export type ModelSettings = { providers: Record<ProviderId, ModelProviderView> };

export type SettingsView = {
  iris: IrisSettings;
  enrichment: EnrichmentSettings;
  models: ModelSettings;
  /** Absolute path of the server-side settings file, shown for operator reference. */
  storagePath: string;
};

/**
 * PATCH semantics: omitted = keep the stored value; `null` or `""` = clear;
 * any other string = replace (trimmed). Provider entries merge field-by-field.
 */
export type SettingsPatch = {
  iris?: { baseUrl?: string | null; caseId?: string | null; apiKey?: string | null };
  enrichment?: {
    virustotalApiKey?: string | null;
    mispUrl?: string | null;
    mispAuthKey?: string | null;
  };
  models?: {
    providers?: Partial<
      Record<ProviderId, { baseUrl?: string | null; apiKey?: string | null; enabled?: boolean }>
    >;
  };
};
