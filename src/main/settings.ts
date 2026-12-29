import { app, safeStorage } from 'electron';
import * as fs from 'fs';
import * as path from 'path';

export type ProviderId = 'openrouter' | 'groq' | 'nvidia' | 'gemini' | 'cerebras' | 'mistral' | 'local';

export interface UserProfile {
  name: string;
  email: string;
  phone: string;
  notes: string;
  shareWithAI: boolean;
}

export interface AppSettings {
  provider: ProviderId;
  apiKey: string;
  apiKeys: string[];
  keysByProvider: Record<ProviderId, string[]>;
  keyTagsByProvider?: Record<ProviderId, string[]>;
  localEndpoint?: string;
  modelId: string;
  maxSteps: number;
  developerMode?: boolean;
  voiceAutoRun?: boolean;
  voiceSpeakReplies?: boolean;
  welcomeDismissed?: boolean;
  userProfile?: UserProfile;
}

interface StoredSettings {
  provider?: ProviderId;
  encryptedApiKey?: string;
  encryptedApiKeys?: string[];
  encryptedKeysByProvider?: Partial<Record<ProviderId, string[]>>;
  keyTagsByProvider?: Partial<Record<ProviderId, string[]>>;
  encryptedUserProfile?: string;
  localEndpoint?: string;
  modelId: string;
  maxSteps: number;
  voiceAutoRun?: boolean;
  voiceSpeakReplies?: boolean;
  welcomeDismissed?: boolean;
}

const EMPTY_PROFILE: UserProfile = { name: '', email: '', phone: '', notes: '', shareWithAI: false };

const DEFAULT_LOCAL_ENDPOINT = 'http://localhost:11434/v1/chat/completions';

const DEFAULT_MODEL_BY_PROVIDER: Record<ProviderId, string> = {
  openrouter: 'google/gemma-4-31b-it:free',
  groq: 'llama-3.1-8b-instant',
  nvidia: 'meta/llama-3.3-70b-instruct',
  gemini: 'gemini-2.0-flash',
  cerebras: 'llama-3.3-70b',
  mistral: 'mistral-small-latest',
  local: 'llama3.2',
};

const ALL_PROVIDERS: ProviderId[] = ['openrouter', 'groq', 'nvidia', 'gemini', 'cerebras', 'mistral', 'local'];
function normalizeProvider(p?: string): ProviderId {
  return ALL_PROVIDERS.includes(p as ProviderId) ? (p as ProviderId) : 'openrouter';
}
function emptyKeysMap(): Record<ProviderId, string[]> {
  return { openrouter: [], groq: [], nvidia: [], gemini: [], cerebras: [], mistral: [], local: [] };
}

const DEFAULT_MAX_STEPS = 20;

function getSettingsPath(): string {
  return path.join(app.getPath('userData'), 'cursorpilot-settings.json');
}

function getDevFlagPath(): string {
  return path.join(app.getPath('userData'), 'developer-mode.flag');
}

function readDevModeFlag(): boolean {
  try {
    const p = getDevFlagPath();
    return fs.existsSync(p) && fs.readFileSync(p, 'utf-8').trim() === '1';
  } catch {
    return false;
  }
}

function writeDevModeFlag(enabled: boolean): void {
  const p = getDevFlagPath();
  if (enabled) {
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, '1', 'utf-8');
  } else if (fs.existsSync(p)) {
    fs.unlinkSync(p);
  }
}

export function loadSettings(): AppSettings {
  const filePath = getSettingsPath();
  const developerMode = readDevModeFlag();
  if (!fs.existsSync(filePath)) {
    return {
      provider: 'openrouter',
      apiKey: '',
      apiKeys: [],
      keysByProvider: emptyKeysMap(),
      modelId: DEFAULT_MODEL_BY_PROVIDER.openrouter,
      maxSteps: DEFAULT_MAX_STEPS,
      developerMode,
    };
  }

  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as StoredSettings;
    const provider = normalizeProvider(raw.provider);

    const decryptList = (arr?: string[]): string[] => {
      if (!Array.isArray(arr) || !safeStorage.isEncryptionAvailable()) return [];
      const out: string[] = [];
      for (const enc of arr) {
        try {
          const dec = safeStorage.decryptString(Buffer.from(enc, 'base64')).trim();
          if (dec) out.push(dec);
        } catch {
          // Skip corrupted entry
        }
      }
      return out;
    };

    const keysByProvider: Record<ProviderId, string[]> = {
      openrouter: decryptList(raw.encryptedKeysByProvider?.openrouter),
      groq: decryptList(raw.encryptedKeysByProvider?.groq),
      nvidia: decryptList(raw.encryptedKeysByProvider?.nvidia),
      gemini: decryptList(raw.encryptedKeysByProvider?.gemini),
      cerebras: decryptList(raw.encryptedKeysByProvider?.cerebras),
      mistral: decryptList(raw.encryptedKeysByProvider?.mistral),
      local: [],
    };

    // Backward compatibility with single-provider storage
    if (ALL_PROVIDERS.every((p) => keysByProvider[p].length === 0)) {
      if (Array.isArray(raw.encryptedApiKeys)) {
        keysByProvider[provider] = decryptList(raw.encryptedApiKeys);
      } else if (raw.encryptedApiKey && safeStorage.isEncryptionAvailable()) {
        const dec = safeStorage.decryptString(Buffer.from(raw.encryptedApiKey, 'base64')).trim();
        if (dec) keysByProvider[provider] = [dec];
      }
    }

    const keyTagsByProvider: Record<ProviderId, string[]> = {
      openrouter: Array.isArray(raw.keyTagsByProvider?.openrouter) ? raw.keyTagsByProvider.openrouter : [],
      groq: Array.isArray(raw.keyTagsByProvider?.groq) ? raw.keyTagsByProvider.groq : [],
      nvidia: Array.isArray(raw.keyTagsByProvider?.nvidia) ? raw.keyTagsByProvider.nvidia : [],
      gemini: Array.isArray(raw.keyTagsByProvider?.gemini) ? raw.keyTagsByProvider.gemini : [],
      cerebras: Array.isArray(raw.keyTagsByProvider?.cerebras) ? raw.keyTagsByProvider.cerebras : [],
      mistral: Array.isArray(raw.keyTagsByProvider?.mistral) ? raw.keyTagsByProvider.mistral : [],
      local: [],
    };

    const apiKeys = keysByProvider[provider];
    return {
      provider,
      apiKey: apiKeys[0] || '',
      apiKeys,
      keysByProvider,
      keyTagsByProvider,
      localEndpoint: raw.localEndpoint || DEFAULT_LOCAL_ENDPOINT,
      modelId: raw.modelId || DEFAULT_MODEL_BY_PROVIDER[provider],
      maxSteps: typeof raw.maxSteps === 'number' && raw.maxSteps > 0 ? raw.maxSteps : DEFAULT_MAX_STEPS,
      developerMode,
      voiceAutoRun: Boolean(raw.voiceAutoRun),
      voiceSpeakReplies: Boolean(raw.voiceSpeakReplies),
      welcomeDismissed: Boolean(raw.welcomeDismissed),
      userProfile: (() => {
        if (!raw.encryptedUserProfile || !safeStorage.isEncryptionAvailable()) return { ...EMPTY_PROFILE };
        try {
          const parsed = JSON.parse(
            safeStorage.decryptString(Buffer.from(raw.encryptedUserProfile, 'base64'))
          ) as Partial<UserProfile>;
          return {
            name: String(parsed.name || ''),
            email: String(parsed.email || ''),
            phone: String(parsed.phone || ''),
            notes: String(parsed.notes || ''),
            shareWithAI: Boolean(parsed.shareWithAI),
          };
        } catch {
          return { ...EMPTY_PROFILE };
        }
      })(),
    };
  } catch {
    return {
      provider: 'openrouter',
      apiKey: '',
      apiKeys: [],
      keysByProvider: emptyKeysMap(),
      modelId: DEFAULT_MODEL_BY_PROVIDER.openrouter,
      maxSteps: DEFAULT_MAX_STEPS,
      developerMode,
    };
  }
}

export function saveSettings(settings: AppSettings): void {
  const filePath = getSettingsPath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });

  const provider = normalizeProvider(settings.provider);

  const clean = (arr?: string[]) => (arr || []).map((k) => k.trim()).filter(Boolean);
  const byProvider: Record<ProviderId, string[]> = {
    openrouter: clean(settings.keysByProvider?.openrouter),
    groq: clean(settings.keysByProvider?.groq),
    nvidia: clean(settings.keysByProvider?.nvidia),
    gemini: clean(settings.keysByProvider?.gemini),
    cerebras: clean(settings.keysByProvider?.cerebras),
    mistral: clean(settings.keysByProvider?.mistral),
    local: [],
  };

  if (byProvider[provider].length === 0 && (settings.apiKeys?.length || settings.apiKey)) {
    byProvider[provider] = clean(settings.apiKeys?.length ? settings.apiKeys : [settings.apiKey]);
  }

  let prevWelcome = false;
  let prevEncryptedProfile: string | undefined;
  try {
    if (fs.existsSync(filePath)) {
      const prev = JSON.parse(fs.readFileSync(filePath, 'utf-8')) as StoredSettings;
      prevWelcome = Boolean(prev.welcomeDismissed);
      prevEncryptedProfile = prev.encryptedUserProfile;
    }
  } catch {
    // Ignore read error
  }

  const stored: StoredSettings = {
    provider,
    localEndpoint: settings.localEndpoint?.trim() || DEFAULT_LOCAL_ENDPOINT,
    modelId: settings.modelId.trim() || DEFAULT_MODEL_BY_PROVIDER[provider],
    maxSteps:
      Number.isFinite(settings.maxSteps) && settings.maxSteps > 0
        ? Math.min(100, Math.floor(settings.maxSteps))
        : DEFAULT_MAX_STEPS,
    keyTagsByProvider: settings.keyTagsByProvider,
    voiceAutoRun: Boolean(settings.voiceAutoRun),
    voiceSpeakReplies: Boolean(settings.voiceSpeakReplies),
    welcomeDismissed: typeof settings.welcomeDismissed === 'boolean' ? settings.welcomeDismissed : prevWelcome,
  };

  if (settings.userProfile) {
    const cleanProfile: UserProfile = {
      name: String(settings.userProfile.name || '').trim().slice(0, 80),
      email: String(settings.userProfile.email || '').trim().slice(0, 120),
      phone: String(settings.userProfile.phone || '').trim().slice(0, 40),
      notes: String(settings.userProfile.notes || '').trim().slice(0, 400),
      shareWithAI: Boolean(settings.userProfile.shareWithAI),
    };
    const hasProfileData = Boolean(cleanProfile.name || cleanProfile.email || cleanProfile.phone || cleanProfile.notes);
    if (hasProfileData) {
      if (!safeStorage.isEncryptionAvailable()) {
        throw new Error('OS safeStorage encryption is not available on this system.');
      }
      stored.encryptedUserProfile = safeStorage.encryptString(JSON.stringify(cleanProfile)).toString('base64');
    }
  } else if (prevEncryptedProfile) {
    stored.encryptedUserProfile = prevEncryptedProfile;
  }

  const hasAny = ALL_PROVIDERS.some((p) => byProvider[p].length > 0);
  if (hasAny) {
    if (!safeStorage.isEncryptionAvailable()) {
      throw new Error('OS safeStorage encryption is not available on this system.');
    }
    stored.encryptedKeysByProvider = {
      openrouter: byProvider.openrouter.map((k) => safeStorage.encryptString(k).toString('base64')),
      groq: byProvider.groq.map((k) => safeStorage.encryptString(k).toString('base64')),
      nvidia: byProvider.nvidia.map((k) => safeStorage.encryptString(k).toString('base64')),
      gemini: byProvider.gemini.map((k) => safeStorage.encryptString(k).toString('base64')),
      cerebras: byProvider.cerebras.map((k) => safeStorage.encryptString(k).toString('base64')),
      mistral: byProvider.mistral.map((k) => safeStorage.encryptString(k).toString('base64')),
    };
  }

  fs.writeFileSync(filePath, JSON.stringify(stored, null, 2), 'utf-8');
  if (typeof settings.developerMode === 'boolean') {
    writeDevModeFlag(settings.developerMode);
  }
}
