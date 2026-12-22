export type SecretState = { set: boolean };
export type IrisSettings = { baseUrl: string; caseId: string; apiKey: SecretState };
export type SettingsView = { iris: IrisSettings; storagePath: string };
export type SettingsPatch = { iris?: { baseUrl?: string | null; caseId?: string | null; apiKey?: string | null } };
