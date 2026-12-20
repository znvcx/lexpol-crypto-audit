/**
 * État en mémoire du coffre du Studio pour la session courante.
 *
 * La DEK n'existe que dans ce module (objet `CryptoKey`), jamais dans localStorage,
 * sessionStorage, l'URL ou les journaux. `lockStudioSession()` supprime toutes les références.
 * Aucune dépendance au client de base de données : les services de données l'importent sans cycle.
 */
import type { RecordKeys, StudioDek } from '../utils/studioE2ee';

export type StudioVaultStatus =
  'signed-out' | 'loading' | 'needs-setup' | 'locked' | 'unlocked' | 'error';

export interface StudioVaultProgress {
  kind: 'migration' | 'rotation';
  done: number;
  total: number;
  skipped: number;
  running: boolean;
}

export interface StudioVaultState {
  status: StudioVaultStatus;
  uid: string | null;
  /** Compte e-mail / mot de passe (sinon : Google, déverrouillage par la phrase uniquement). */
  isPasswordAccount: boolean;
  hasPasswordEnvelope: boolean;
  rememberDevice: boolean;
  rotationPending: boolean;
  progress: StudioVaultProgress | null;
  errorCode?: string;
}

export class StudioVaultLockedError extends Error {
  constructor() {
    super('Studio vault is locked');
    this.name = 'StudioVaultLockedError';
  }
}

const INITIAL_STATE: StudioVaultState = {
  status: 'signed-out',
  uid: null,
  isPasswordAccount: false,
  hasPasswordEnvelope: false,
  rememberDevice: false,
  rotationPending: false,
  progress: null,
};

/** Tant que la session est restaurée, un utilisateur déjà connecté voit « chargement », pas le mode invité. */
function initialStatus(): StudioVaultStatus {
  try {
    return typeof localStorage !== 'undefined' &&
      localStorage.getItem('lexpol_logged_in') === 'true'
      ? 'loading'
      : 'signed-out';
  } catch {
    return 'signed-out';
  }
}

let state: StudioVaultState = { ...INITIAL_STATE, status: initialStatus() };
let keys: RecordKeys | null = null;
const listeners = new Set<(s: StudioVaultState) => void>();

export function getStudioVaultState(): StudioVaultState {
  return state;
}

export function setStudioVaultState(patch: Partial<StudioVaultState>): void {
  state = { ...state, ...patch };
  for (const listener of Array.from(listeners)) {
    try {
      listener(state);
    } catch {
      // un écouteur défaillant ne doit pas bloquer les autres
    }
  }
}

export function subscribeStudioVault(listener: (s: StudioVaultState) => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function setSessionKeys(
  uid: string,
  active: StudioDek,
  ring?: Map<string, CryptoKey>,
  strictV2?: boolean,
  strictV3?: boolean,
  strictStylePrompt?: boolean
): void {
  keys = {
    uid,
    active,
    ring: ring || new Map([[active.keyId, active.key]]),
    strictV2: Boolean(strictV2),
    strictV3: Boolean(strictV3),
    strictStylePrompt: Boolean(strictStylePrompt),
  };
}

/** Clés de la session si le coffre est ouvert pour cet utilisateur, sinon `null`. */
export function getRecordKeys(uid?: string | null): RecordKeys | null {
  if (!keys || state.status !== 'unlocked') return null;
  if (uid && keys.uid !== uid) return null;
  return keys;
}

export function requireRecordKeys(uid?: string | null): RecordKeys {
  const k = getRecordKeys(uid);
  if (!k) throw new StudioVaultLockedError();
  return k;
}

/** Oublie les clés (verrouillage, déconnexion, changement de compte). */
export function lockStudioSession(nextStatus: StudioVaultStatus = 'locked'): void {
  if (keys) keys.ring.clear();
  keys = null;
  setStudioVaultState({ status: nextStatus, progress: null, errorCode: undefined });
}
