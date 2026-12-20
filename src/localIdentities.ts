/**
 * Mode « Identités locales uniquement » (Art. 320 CP / Secret de fonction).
 *
 * Lorsque ce mode est activé par l'utilisateur :
 * - Les vraies valeurs nominatives (noms, prénoms, dates de naissance, téléphones, plaques, adresses,
 *   et les `realName` des entités impliquées dans les notes, dossiers et rapports Studio) ne quittent
 *   JAMAIS l'appareil, même sous forme chiffrée E2EE, vers le serveur PocketBase. Cela vaut pour la note,
 *   y compris ses lieux (adresse et coordonnées du lieu principal et des lieux supplémentaires).
 * - Elles sont conservées exclusivement dans le coffre local de l'appareil (`LVv2:` dans localStorage,
 *   chiffré avec la clé CryptoKey non-extractible stockée dans IndexedDB).
 * - Avant l'envoi au serveur PocketBase, les champs nominatifs sont vidés ou remplacés par leurs alias
 *   (`[PERSON_01_NAME]`, `[VEHICLE_01]`, etc.).
 * - À la lecture sur cet appareil, le registre local réconcilie automatiquement les enregistrements
 *   avec leurs vraies identités. Sur un autre appareil, la note ou le rapport reste 100 % fonctionnel
 *   avec ses alias.
 */
import {
  FieldNote,
  InvolvedEntity,
  Language,
  NotePlace,
  NoteRecordEntry,
  NoteTemplate,
  ReformulationRecord,
} from '../types';
import { DEFAULT_NOTE_TEMPLATE, maskNoteText } from '../utils/fieldNotes';
import { auth } from './pocketbase';
import { getStoredLanguage } from './storage';
import { readLocalVault, writeLocalVault } from '../utils/studioCrypto';
import { getUserSetting, setUserSetting } from './pbStore';

export const LOCAL_IDENTITIES_STORAGE_KEY = 'lexpol_local_identities_v1';
const LOCAL_IDENTITIES_PREF_LOCAL_KEY = 'lexpol_local_identities_only_pref_v1';
const LOCAL_IDENTITIES_SETTING_KEY = 'local_identities_only';
export const LOCAL_IDENTITIES_CHANGED_EVENT = 'lexpol_local_identities_only_changed';

export interface LocalNoteIdentitySnapshot {
  location?: string;
  previousLocations?: string[];
  /** Coordonnées du lieu principal et lieux supplémentaires (adresse, libellé, coordonnées). */
  coords?: FieldNote['coords'];
  places?: NotePlace[];
  identities?: Array<{
    id: string;
    alias: string;
    values: Record<string, string>;
    previous?: Record<string, string[]>;
  }>;
  vehicles?: Array<{
    id: string;
    alias: string;
    values: Record<string, string>;
    previous?: Record<string, string[]>;
  }>;
  entities?: InvolvedEntity[];
  /** Écritures du texte (noms tels qu'écrits) : elles restent sur l'appareil comme les fiches. */
  textForms?: Record<string, string[]>;
  reference?: string;
  case?: FieldNote['case'];
  tasks?: FieldNote['tasks'];
}

export interface LocalIdentityRegistry {
  notes: Record<string, LocalNoteIdentitySnapshot>;
  reports: Record<string, InvolvedEntity[]>;
  dossiers: Record<string, Record<string, InvolvedEntity[]>>;
}

function emptyRegistry(): LocalIdentityRegistry {
  return { notes: {}, reports: {}, dossiers: {} };
}

function loadRegistry(): LocalIdentityRegistry {
  const data = readLocalVault<LocalIdentityRegistry>(LOCAL_IDENTITIES_STORAGE_KEY);
  if (!data || typeof data !== 'object') return emptyRegistry();
  return {
    notes: data.notes && typeof data.notes === 'object' ? data.notes : {},
    reports: data.reports && typeof data.reports === 'object' ? data.reports : {},
    dossiers: data.dossiers && typeof data.dossiers === 'object' ? data.dossiers : {},
  };
}

function saveRegistry(reg: LocalIdentityRegistry): Promise<void> {
  return writeLocalVault(LOCAL_IDENTITIES_STORAGE_KEY, reg);
}

// ---------------------------------------------------------------------------
// Réglage « Identités locales uniquement » (actif / inactif)
// ---------------------------------------------------------------------------

let enabledCache: boolean | null = null;
let enabledCacheUid: string | null = null;

function ensureCacheUid(): void {
  const currentUid = auth?.currentUser?.uid || null;
  if (currentUid !== enabledCacheUid) {
    enabledCacheUid = currentUid;
    enabledCache = null;
  }
}

export function isLocalIdentitiesOnlyEnabled(): boolean {
  ensureCacheUid();
  if (enabledCache !== null) return enabledCache;
  try {
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(LOCAL_IDENTITIES_PREF_LOCAL_KEY);
      if (raw !== null) {
        enabledCache = raw === 'true';
        return enabledCache;
      }
    }
  } catch {
    // ignore
  }
  return false;
}

export async function fetchLocalIdentitiesOnlySetting(): Promise<boolean> {
  const localVal = isLocalIdentitiesOnlyEnabled();
  const user = auth?.currentUser;
  if (!user) return localVal;
  try {
    const remote = await getUserSetting<{ enabled?: unknown }>(
      user.uid,
      LOCAL_IDENTITIES_SETTING_KEY
    );
    if (typeof remote?.enabled === 'boolean') {
      enabledCacheUid = user.uid;
      enabledCache = remote.enabled;
      try {
        localStorage.setItem(LOCAL_IDENTITIES_PREF_LOCAL_KEY, String(remote.enabled));
      } catch {}
      return remote.enabled;
    }
  } catch {
    // ignore
  }
  return localVal;
}

export async function setLocalIdentitiesOnlyEnabled(enabled: boolean): Promise<boolean> {
  ensureCacheUid();
  enabledCache = Boolean(enabled);
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(LOCAL_IDENTITIES_PREF_LOCAL_KEY, String(Boolean(enabled)));
    }
  } catch {}
  if (typeof window !== 'undefined') {
    window.dispatchEvent(
      new CustomEvent(LOCAL_IDENTITIES_CHANGED_EVENT, { detail: { enabled: Boolean(enabled) } })
    );
  }
  const user = auth?.currentUser;
  if (user) {
    await setUserSetting(user.uid, LOCAL_IDENTITIES_SETTING_KEY, { enabled: Boolean(enabled) });
  }
  return Boolean(enabled);
}

// ---------------------------------------------------------------------------
// Notes de terrain : séparation et réconciliation des identités
// ---------------------------------------------------------------------------

function maskedKeysFromTemplate(template?: NoteTemplate): {
  identity: Set<string>;
  vehicle: Set<string>;
} {
  const tpl = template || DEFAULT_NOTE_TEMPLATE;
  return {
    identity: new Set(tpl.identity.filter((d) => d.masked).map((d) => d.key)),
    vehicle: new Set(tpl.vehicle.filter((d) => d.masked).map((d) => d.key)),
  };
}

function maskCaseTexts(
  note: FieldNote,
  template: NoteTemplate,
  language: Language
): FieldNote['case'] {
  if (!note.case) return undefined;
  const m = (val?: string) => (val ? maskNoteText(val, note, template, language) : val);
  return {
    ...note.case,
    title: m(note.case.title),
    content: m(note.case.content),
    customFields: note.case.customFields?.map((f) => ({
      ...f,
      value: m(f.value) || '',
    })),
    logs: note.case.logs?.map((l) => ({ ...l, content: m(l.content) || '' })),
  };
}

function maskTasksTexts(
  note: FieldNote,
  template: NoteTemplate,
  language: Language
): FieldNote['tasks'] {
  if (!note.tasks?.length) return note.tasks;
  return note.tasks.map((t) => ({
    ...t,
    title: t.title ? maskNoteText(t.title, note, template, language) : t.title,
  }));
}

function stripMaskedRecordValues(
  records: NoteRecordEntry[],
  maskedKeys: Set<string>
): NoteRecordEntry[] {
  return (records || []).map((r) => {
    const cleanValues: Record<string, string> = {};
    for (const [k, v] of Object.entries(r.values || {})) {
      // On ne conserve pour le serveur que les champs non nominatifs (ex. rôle, sexe, marque, couleur, dégâts)
      if (!maskedKeys.has(k) && k !== 'lastName' && k !== 'firstName' && k !== 'plate') {
        cleanValues[k] = v;
      }
    }
    return {
      id: r.id,
      alias: r.alias,
      values: cleanValues,
    };
  });
}

/**
 * Enregistre localement les vraies identités de la note dans le coffre de l'appareil,
 * et renvoie une copie de la note purgée de toute identité réelle si le mode est actif.
 */
export async function prepareFieldNoteForCloudSync(
  note: FieldNote,
  template?: NoteTemplate
): Promise<FieldNote> {
  const reg = loadRegistry();
  reg.notes[note.id] = {
    location: note.location,
    previousLocations: note.previousLocations,
    ...(note.coords ? { coords: { ...note.coords } } : {}),
    ...(note.places?.length ? { places: note.places.map((p) => ({ ...p, ...(p.coords ? { coords: { ...p.coords } } : {}) })) } : {}),
    identities: (note.identities || []).map((r) => ({
      id: r.id,
      alias: r.alias,
      values: { ...(r.values || {}) },
      ...(r.previous ? { previous: { ...r.previous } } : {}),
    })),
    vehicles: (note.vehicles || []).map((r) => ({
      id: r.id,
      alias: r.alias,
      values: { ...(r.values || {}) },
      ...(r.previous ? { previous: { ...r.previous } } : {}),
    })),
    entities: (note.entities || []).map((e) => ({ ...e })),
    ...(note.textForms ? { textForms: note.textForms } : {}),
    ...(note.reference ? { reference: note.reference } : {}),
    ...(note.case ? { case: note.case } : {}),
    ...(note.tasks?.length ? { tasks: note.tasks } : {}),
  };
  await saveRegistry(reg);

  if (!isLocalIdentitiesOnlyEnabled()) {
    return note;
  }

  const tpl = template || DEFAULT_NOTE_TEMPLATE;
  const lang = getStoredLanguage() || 'fr';
  const maskedKeys = maskedKeysFromTemplate(tpl);
  return {
    ...note,
    reference: note.reference ? maskNoteText(note.reference, note, tpl, lang) : note.reference,
    case: maskCaseTexts(note, tpl, lang),
    tasks: maskTasksTexts(note, tpl, lang),
    location: '',
    previousLocations: undefined,
    // Adresses et coordonnées ne quittent pas l'appareil : seuls l'identifiant et l'alias des lieux restent.
    coords: undefined,
    places: note.places?.map((p) => ({ id: p.id, alias: p.alias, address: '' })),
    textForms: undefined,
    identities: stripMaskedRecordValues(note.identities || [], maskedKeys.identity),
    vehicles: stripMaskedRecordValues(note.vehicles || [], maskedKeys.vehicle),
    entities: (note.entities || []).map((e) => ({
      id: e.id,
      type: e.type,
      alias: e.alias,
      realName: e.alias,
    })),
  };
}

/** Oublie les vraies identités d'une note supprimée : rien ne doit rester dans le coffre local. */
export async function forgetLocalNoteIdentities(noteId: string): Promise<void> {
  const reg = loadRegistry();
  if (!(noteId in reg.notes)) return;
  delete reg.notes[noteId];
  await saveRegistry(reg);
}

/**
 * Réconcilie une note chargée depuis le serveur avec les vraies identités stockées sur cet appareil.
 */
export function hydrateFieldNoteWithLocalIdentities(note: FieldNote): FieldNote {
  const reg = loadRegistry();
  const snap = reg.notes[note.id];
  if (!snap) return note;

  const mergeRecords = (
    remoteList: NoteRecordEntry[],
    localList: LocalNoteIdentitySnapshot['identities']
  ): NoteRecordEntry[] => {
    if (!Array.isArray(localList) || localList.length === 0) return remoteList;
    const byId = new Map(localList.map((item) => [item.id, item]));
    const byAlias = new Map(localList.map((item) => [item.alias, item]));
    return (remoteList || []).map((rem) => {
      const loc = byId.get(rem.id) || byAlias.get(rem.alias);
      if (!loc) return rem;
      const mergedValues: Record<string, string> = { ...loc.values };
      for (const [k, v] of Object.entries(rem.values || {})) {
        if (v && v.trim()) mergedValues[k] = v;
      }
      return {
        ...rem,
        values: mergedValues,
        ...(rem.previous || loc.previous
          ? { previous: { ...(loc.previous || {}), ...(rem.previous || {}) } }
          : {}),
      };
    });
  };

  const mergeEntities = (
    remoteEntities: InvolvedEntity[] | undefined,
    localEntities: InvolvedEntity[] | undefined
  ): InvolvedEntity[] | undefined => {
    if (!Array.isArray(localEntities) || localEntities.length === 0) return remoteEntities;
    if (!Array.isArray(remoteEntities) || remoteEntities.length === 0) return localEntities;
    const byAlias = new Map(localEntities.map((e) => [e.alias, e]));
    return remoteEntities.map((rem) => {
      const loc = byAlias.get(rem.alias);
      if (loc && (!rem.realName || rem.realName === rem.alias)) {
        return { ...rem, realName: loc.realName, previousNames: loc.previousNames };
      }
      return rem;
    });
  };

  const mergePlaces = (remote: NotePlace[] | undefined, local: NotePlace[] | undefined): NotePlace[] | undefined => {
    if (!Array.isArray(local) || local.length === 0) return remote;
    if (!Array.isArray(remote) || remote.length === 0) return remote;
    const byId = new Map(local.map((p) => [p.id, p]));
    return remote.map((rem) => {
      const loc = byId.get(rem.id);
      if (!loc || (rem.address && rem.address.trim())) return rem;
      return {
        ...rem,
        address: loc.address,
        ...(loc.label && !rem.label ? { label: loc.label } : {}),
        ...(loc.coords && !rem.coords ? { coords: loc.coords } : {}),
      };
    });
  };
  const places = mergePlaces(note.places, snap.places);

  return {
    ...note,
    ...(!note.coords && snap.coords ? { coords: snap.coords } : {}),
    ...(places ? { places } : {}),
    location: note.location && note.location.trim() ? note.location : snap.location || '',
    ...(note.previousLocations?.length
      ? { previousLocations: note.previousLocations }
      : snap.previousLocations?.length
        ? { previousLocations: snap.previousLocations }
        : {}),
    ...(note.textForms || snap.textForms ? { textForms: note.textForms || snap.textForms } : {}),
    ...(snap.reference ? { reference: snap.reference } : {}),
    ...(snap.case ? { case: snap.case } : {}),
    ...(snap.tasks?.length ? { tasks: snap.tasks } : {}),
    identities: mergeRecords(note.identities || [], snap.identities),
    vehicles: mergeRecords(note.vehicles || [], snap.vehicles),
    ...(mergeEntities(note.entities, snap.entities)
      ? { entities: mergeEntities(note.entities, snap.entities) }
      : {}),
  };
}

// ---------------------------------------------------------------------------
// Rapports Studio (reformulations) & Dossiers
// ---------------------------------------------------------------------------

export async function prepareReformulationForCloudSync(
  record: ReformulationRecord
): Promise<ReformulationRecord> {
  if (Array.isArray(record.involvedEntities) && record.involvedEntities.length > 0) {
    const reg = loadRegistry();
    reg.reports[record.id] = record.involvedEntities.map((e) => ({ ...e }));
    await saveRegistry(reg);
  }
  if (!isLocalIdentitiesOnlyEnabled()) return record;
  return {
    ...record,
    ...(Array.isArray(record.involvedEntities)
      ? {
          involvedEntities: record.involvedEntities.map((e) => ({
            ...e,
            realName: e.alias,
            previousNames: undefined,
          })),
        }
      : {}),
  };
}

export function hydrateReformulationWithLocalIdentities(
  record: ReformulationRecord
): ReformulationRecord {
  if (!Array.isArray(record.involvedEntities)) return record;
  const reg = loadRegistry();
  const localEntities = reg.reports[record.id];
  if (!Array.isArray(localEntities) || localEntities.length === 0) return record;
  const byAlias = new Map(localEntities.map((e) => [e.alias, e]));
  return {
    ...record,
    involvedEntities: record.involvedEntities.map((rem) => {
      const loc = byAlias.get(rem.alias);
      if (loc && (!rem.realName || rem.realName === rem.alias)) {
        return { ...rem, realName: loc.realName };
      }
      return rem;
    }),
  };
}
