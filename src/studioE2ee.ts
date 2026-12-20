/**
 * Chiffrement de bout en bout du Mode Studio (schéma v2).
 *
 * - Chaque utilisateur possède une clé maîtresse aléatoire (DEK, AES-GCM 256 bits) générée
 *   sur son appareil. Elle n'est jamais envoyée en clair au serveur.
 * - La DEK est stockée dans PocketBase uniquement sous forme d'enveloppes chiffrées :
 *     · `wrappedDekPassword` : clé dérivée du mot de passe (PBKDF2-SHA256, ≥ 600 000 itérations) ;
 *     · `wrappedDekPhrase`   : clé dérivée de la phrase de récupération BIP-39 (HKDF-SHA256).
 * - Chaque champ sensible est chiffré en AES-GCM avec un IV aléatoire de 12 octets et des données
 *   associées liant le texte chiffré au compte (`uid`), à la version du schéma et à la clé.
 *
 * Toutes les opérations passent par WebCrypto (`crypto.subtle`). Ce module est pur : il ne
 * touche ni la base de données, ni le stockage du navigateur, et ne journalise jamais de secret.
 */
import {
  AnalysisRecord,
  Dossier,
  FieldNote,
  InvolvedEntity,
  ReformulationRecord,
  SavedLocation,
} from '../types';
import { BIP39_ENGLISH_WORDLIST } from './bip39English';
import { decryptLegacyString, isLegacyCiphertext } from './studioCryptoLegacy';

export const E2EE_SCHEME_VERSION = 2;
export const RECORD_PREFIX = 'ENCv2:';
/** Format v3 : le texte chiffré est lié à son enregistrement (collection, identifiant, échéance). */
export const RECORD_PREFIX_V3 = 'ENCv3:';
export const PBKDF2_MIN_ITERATIONS = 600_000;
/** Plafond : des paramètres venus du serveur ne doivent pas bloquer l'onglet (déni de service). */
export const PBKDF2_MAX_ITERATIONS = 10_000_000;
export const RECOVERY_PHRASE_WORD_COUNT = 24;
export const UNREADABLE_PLACEHOLDER = '[Données chiffrées illisibles]';

const AAD_NAMESPACE = 'lexpol.ch/studio-e2ee';
const PHRASE_HKDF_INFO = 'lexpol-studio-phrase-kek-v2';
const DEK_USAGES: KeyUsage[] = ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey'];

export type VaultCryptoErrorCode = 'invalid-phrase' | 'wrong-secret' | 'corrupted' | 'kdf-params';

/** Erreur cryptographique. Le message ne contient jamais de secret. */
export class VaultCryptoError extends Error {
  readonly code: VaultCryptoErrorCode;
  constructor(code: VaultCryptoErrorCode, message?: string) {
    super(message || code);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

export interface StudioDek {
  key: CryptoKey;
  /** Identifiant public aléatoire de la génération de clé (permet de reconnaître la clé d'un texte chiffré). */
  keyId: string;
}

export interface WrappedKeyBlob {
  iv: string;
  ct: string;
}

export interface PasswordKdfParams {
  name: 'PBKDF2';
  hash: 'SHA-256';
  iterations: number;
  salt: string;
}

export interface PhraseKdfParams {
  name: 'HKDF';
  hash: 'SHA-256';
  salt: string;
  info: string;
}

export interface StudioKeyEnvelopes {
  keyId: string;
  kdf: { password?: PasswordKdfParams; phrase: PhraseKdfParams };
  wrappedDekPassword?: WrappedKeyBlob;
  wrappedDekPhrase: WrappedKeyBlob;
}

export type KeyRotationMode = 'convenience' | 'revocation';

/** Rechiffrement en cours après une réinitialisation de la phrase de récupération. */
export interface StudioKeyRotation {
  /** `convenience` (reprise possible par l'ancien secret) ou `revocation` (ancien secret révoqué). */
  mode?: KeyRotationMode;
  startedAt: string;
  next: StudioKeyEnvelopes;
  /** Nouvelle DEK chiffrée par l'actuelle (mode `convenience` uniquement ; absente en mode `revocation`). */
  wrappedNextDekByCurrent?: WrappedKeyBlob;
  wrappedCurrentDekByNext: WrappedKeyBlob;
}

/** Contenu de `users/{uid}/settings/crypto` : uniquement des données chiffrées ou publiques. */
export interface StudioCryptoDocument extends StudioKeyEnvelopes {
  version: typeof E2EE_SCHEME_VERSION;
  /** Compteur monotone authentifié par `metadataAuth` contre le retour arrière. */
  generation?: number;
  /** Tag AES-GCM authentifiant `generation` et les métadonnées en clair du document. */
  metadataAuth?: WrappedKeyBlob;
  createdAt: string;
  updatedAt: string;
  legacyMigratedAt?: string;
  stylePromptMigratedAt?: string;
  /** Date du chiffrement effectif de `users.writingStylePrompt` au format ENCv3 (`users|<uid>`). */
  stylePromptEncryptedAt?: string;
  /** Date de la réécriture de tous les enregistrements au format ENCv3 (liés à leur enregistrement). */
  recordBindingMigratedAt?: string;
  rotation?: StudioKeyRotation;
}

// ---------------------------------------------------------------------------
// Encodages
// ---------------------------------------------------------------------------

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (typeof b64 !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    throw new VaultCryptoError('corrupted', 'Invalid base64 payload');
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function randomBytes(length: number): Uint8Array {
  const buf = new Uint8Array(length);
  crypto.getRandomValues(buf);
  return buf;
}

function aad(uid: string, purpose: string): Uint8Array {
  if (!uid) throw new VaultCryptoError('corrupted', 'Missing account identifier');
  return utf8Encoder.encode(`${AAD_NAMESPACE}|v${E2EE_SCHEME_VERSION}|${uid}|${purpose}`);
}

// ---------------------------------------------------------------------------
// Clé maîtresse (DEK)
// ---------------------------------------------------------------------------

/** Génère une DEK aléatoire de 256 bits (`crypto.getRandomValues`). */
export async function generateDek(): Promise<StudioDek> {
  const raw = randomBytes(32);
  try {
    const key = await crypto.subtle.importKey(
      'raw',
      raw as BufferSource,
      { name: 'AES-GCM' },
      true,
      DEK_USAGES
    );
    return { key, keyId: bytesToHex(randomBytes(8)) };
  } finally {
    raw.fill(0);
  }
}

// ---------------------------------------------------------------------------
// Phrase de récupération BIP-39 (24 mots, 256 bits d'entropie + 8 bits de somme de contrôle)
// ---------------------------------------------------------------------------

const WORD_INDEX = new Map<string, number>(BIP39_ENGLISH_WORDLIST.map((w, i) => [w, i]));

async function sha256(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}

export async function entropyToMnemonic(entropy: Uint8Array): Promise<string[]> {
  if (entropy.length !== 32)
    throw new VaultCryptoError('invalid-phrase', 'Entropy must be 256 bits');
  const checksum = (await sha256(entropy))[0];
  const bits: number[] = [];
  for (const byte of entropy) for (let i = 7; i >= 0; i--) bits.push((byte >> i) & 1);
  for (let i = 7; i >= 0; i--) bits.push((checksum >> i) & 1);
  const words: string[] = [];
  for (let w = 0; w < RECOVERY_PHRASE_WORD_COUNT; w++) {
    let index = 0;
    for (let b = 0; b < 11; b++) index = (index << 1) | bits[w * 11 + b];
    words.push(BIP39_ENGLISH_WORDLIST[index]);
  }
  return words;
}

export async function mnemonicToEntropy(words: readonly string[]): Promise<Uint8Array> {
  if (words.length !== RECOVERY_PHRASE_WORD_COUNT) {
    throw new VaultCryptoError('invalid-phrase', 'A recovery phrase has 24 words');
  }
  const bits: number[] = [];
  for (const word of words) {
    const index = WORD_INDEX.get(word);
    if (index === undefined)
      throw new VaultCryptoError('invalid-phrase', 'Unknown word in recovery phrase');
    for (let b = 10; b >= 0; b--) bits.push((index >> b) & 1);
  }
  const entropy = new Uint8Array(32);
  for (let i = 0; i < 256; i++) entropy[i >> 3] |= bits[i] << (7 - (i & 7));
  let checksum = 0;
  for (let i = 256; i < 264; i++) checksum = (checksum << 1) | bits[i];
  if ((await sha256(entropy))[0] !== checksum) {
    entropy.fill(0);
    throw new VaultCryptoError('invalid-phrase', 'Recovery phrase checksum mismatch');
  }
  return entropy;
}

export interface GeneratedRecoveryPhrase {
  words: string[];
  entropy: Uint8Array;
}

export async function generateRecoveryPhrase(): Promise<GeneratedRecoveryPhrase> {
  const entropy = randomBytes(32);
  return { words: await entropyToMnemonic(entropy), entropy };
}

/** Résout un mot saisi : mot exact, ou préfixe d'au moins 4 lettres (unique dans la liste BIP-39). */
function resolveWord(token: string): string | null {
  if (WORD_INDEX.has(token)) return token;
  if (token.length < 4) return null;
  const prefix = token.slice(0, 4);
  const match = BIP39_ENGLISH_WORDLIST.find((w) => w.startsWith(prefix));
  return match && (match === token || match.startsWith(token)) ? match : null;
}

export interface PhraseInputCheck {
  ok: boolean;
  words: string[];
  reason?: 'length' | 'unknown-word' | 'checksum';
  /** Positions (1 à 24) des mots non reconnus. */
  unknownPositions?: number[];
}

/** Normalise une saisie libre (espaces, retours à la ligne, numérotation « 1. », majuscules). */
export function tokenizeRecoveryPhrase(input: string): string[] {
  return (input || '')
    .normalize('NFKD')
    .toLowerCase()
    .replace(/[^a-z\s]/g, ' ')
    .split(/\s+/)
    .filter(Boolean);
}

export async function checkRecoveryPhraseInput(input: string): Promise<PhraseInputCheck> {
  const tokens = tokenizeRecoveryPhrase(input);
  const resolved = tokens.map(resolveWord);
  const unknownPositions = resolved.flatMap((w, i) => (w ? [] : [i + 1]));
  const words = resolved.map((w, i) => w || tokens[i]);
  if (unknownPositions.length > 0)
    return { ok: false, words, reason: 'unknown-word', unknownPositions };
  if (words.length !== RECOVERY_PHRASE_WORD_COUNT) return { ok: false, words, reason: 'length' };
  try {
    const entropy = await mnemonicToEntropy(words);
    entropy.fill(0);
    return { ok: true, words };
  } catch {
    return { ok: false, words, reason: 'checksum' };
  }
}

/** Tire `count` positions distinctes (0-indexées) pour la confirmation de la phrase. */
export function pickConfirmationPositions(count = 3, total = RECOVERY_PHRASE_WORD_COUNT): number[] {
  const picked = new Set<number>();
  const buf = new Uint32Array(1);
  while (picked.size < Math.min(count, total)) {
    crypto.getRandomValues(buf);
    picked.add(buf[0] % total);
  }
  return Array.from(picked).sort((a, b) => a - b);
}

// ---------------------------------------------------------------------------
// Clés d'enveloppe (KEK)
// ---------------------------------------------------------------------------

/** Le sel généré par l'application fait 16 octets : un document serveur modifié ne peut pas en imposer un autre. */
function hasExpectedSalt(salt: unknown): boolean {
  if (typeof salt !== 'string') return false;
  try {
    return base64ToBytes(salt).length === 16;
  } catch {
    return false;
  }
}

export async function derivePasswordKek(
  password: string,
  params: PasswordKdfParams
): Promise<CryptoKey> {
  if (
    params.name !== 'PBKDF2' ||
    params.hash !== 'SHA-256' ||
    !(params.iterations >= PBKDF2_MIN_ITERATIONS) ||
    !(params.iterations <= PBKDF2_MAX_ITERATIONS) ||
    !hasExpectedSalt(params.salt)
  ) {
    throw new VaultCryptoError('kdf-params', 'Password KDF parameters below the required minimum');
  }
  const base = await crypto.subtle.importKey(
    'raw',
    utf8Encoder.encode(password.normalize('NFC')) as BufferSource,
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: base64ToBytes(params.salt) as BufferSource,
      iterations: params.iterations,
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export async function derivePhraseKek(
  entropy: Uint8Array,
  params: PhraseKdfParams
): Promise<CryptoKey> {
  if (
    params.name !== 'HKDF' ||
    params.hash !== 'SHA-256' ||
    params.info !== PHRASE_HKDF_INFO ||
    !hasExpectedSalt(params.salt)
  ) {
    throw new VaultCryptoError('kdf-params', 'Unsupported phrase KDF');
  }
  const base = await crypto.subtle.importKey('raw', entropy as BufferSource, 'HKDF', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: base64ToBytes(params.salt) as BufferSource,
      info: utf8Encoder.encode(params.info) as BufferSource,
    },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

export function newPasswordKdfParams(): PasswordKdfParams {
  return {
    name: 'PBKDF2',
    hash: 'SHA-256',
    iterations: PBKDF2_MIN_ITERATIONS,
    salt: bytesToBase64(randomBytes(16)),
  };
}

export function newPhraseKdfParams(): PhraseKdfParams {
  return {
    name: 'HKDF',
    hash: 'SHA-256',
    salt: bytesToBase64(randomBytes(16)),
    info: PHRASE_HKDF_INFO,
  };
}

export async function wrapDek(
  dek: StudioDek,
  kek: CryptoKey,
  uid: string,
  purpose: string
): Promise<WrappedKeyBlob> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.wrapKey('raw', dek.key, kek, {
    name: 'AES-GCM',
    iv: iv as BufferSource,
    additionalData: aad(uid, `${purpose}|${dek.keyId}`) as BufferSource,
  });
  return { iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ct)) };
}

export async function unwrapDek(
  blob: WrappedKeyBlob,
  kek: CryptoKey,
  uid: string,
  purpose: string,
  keyId: string,
  extractable = true
): Promise<StudioDek> {
  let key: CryptoKey;
  try {
    key = await crypto.subtle.unwrapKey(
      'raw',
      base64ToBytes(blob.ct) as BufferSource,
      kek,
      {
        name: 'AES-GCM',
        iv: base64ToBytes(blob.iv) as BufferSource,
        additionalData: aad(uid, `${purpose}|${keyId}`) as BufferSource,
      },
      { name: 'AES-GCM' },
      extractable,
      extractable ? DEK_USAGES : ['encrypt', 'decrypt']
    );
  } catch {
    throw new VaultCryptoError('wrong-secret', 'Unable to open the key envelope');
  }
  return { key, keyId };
}

// ---------------------------------------------------------------------------
// Enveloppes et document du coffre (réglage `crypto`)
// ---------------------------------------------------------------------------

export async function createKeyEnvelopes(options: {
  uid: string;
  dek: StudioDek;
  phraseEntropy: Uint8Array;
  password?: string | null;
}): Promise<StudioKeyEnvelopes> {
  const { uid, dek, phraseEntropy, password } = options;
  const phraseParams = newPhraseKdfParams();
  const envelopes: StudioKeyEnvelopes = {
    keyId: dek.keyId,
    kdf: { phrase: phraseParams },
    wrappedDekPhrase: await wrapDek(
      dek,
      await derivePhraseKek(phraseEntropy, phraseParams),
      uid,
      'dek-phrase'
    ),
  };
  if (password) {
    const passwordParams = newPasswordKdfParams();
    envelopes.kdf.password = passwordParams;
    envelopes.wrappedDekPassword = await wrapDek(
      dek,
      await derivePasswordKek(password, passwordParams),
      uid,
      'dek-password'
    );
  }
  return envelopes;
}

function cryptoDocMetadataAad(doc: StudioCryptoDocument, uid: string): Uint8Array {
  const payload = JSON.stringify({
    v: doc.version,
    uid,
    keyId: doc.keyId,
    generation: doc.generation ?? 0,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
    legacyMigratedAt: doc.legacyMigratedAt || null,
    stylePromptMigratedAt: doc.stylePromptMigratedAt || null,
    stylePromptEncryptedAt: doc.stylePromptEncryptedAt || null,
    recordBindingMigratedAt: doc.recordBindingMigratedAt || null,
    rotationMode: doc.rotation?.mode || null,
    rotationStartedAt: doc.rotation?.startedAt || null,
    rotationNextKeyId: doc.rotation?.next?.keyId || null,
  });
  return aad(uid, `crypto-doc-meta|${payload}`);
}

/** Authentifie la génération et les métadonnées du document du coffre avec la DEK active. */
export async function signCryptoDocumentMetadata(
  doc: StudioCryptoDocument,
  uid: string,
  dek: StudioDek
): Promise<StudioCryptoDocument> {
  const signed: StudioCryptoDocument = {
    ...doc,
    generation: doc.generation ?? 1,
  };
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv as BufferSource,
      additionalData: cryptoDocMetadataAad(signed, uid) as BufferSource,
    },
    dek.key,
    new Uint8Array(0) as BufferSource
  );
  signed.metadataAuth = {
    iv: bytesToBase64(iv),
    ct: bytesToBase64(new Uint8Array(ct)),
  };
  return signed;
}

/** Vérifie le tag d'authentification des métadonnées du document du coffre. */
export async function verifyCryptoDocumentMetadata(
  doc: StudioCryptoDocument,
  uid: string,
  ring: Map<string, CryptoKey>
): Promise<boolean> {
  if (!doc.metadataAuth) return false;
  const candidateKeys: CryptoKey[] = [];
  if (doc.rotation?.next?.keyId) {
    const nextKey = ring.get(doc.rotation.next.keyId);
    if (nextKey) candidateKeys.push(nextKey);
  }
  const currentKey = ring.get(doc.keyId);
  if (currentKey) candidateKeys.push(currentKey);
  if (candidateKeys.length === 0) return false;

  let iv: Uint8Array;
  let ct: Uint8Array;
  try {
    iv = base64ToBytes(doc.metadataAuth.iv);
    ct = base64ToBytes(doc.metadataAuth.ct);
  } catch {
    return false;
  }
  const additionalData = cryptoDocMetadataAad(doc, uid) as BufferSource;
  for (const key of candidateKeys) {
    try {
      await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv as BufferSource, additionalData },
        key,
        ct as BufferSource
      );
      return true;
    } catch {
      // essayer la clé suivante
    }
  }
  return false;
}

export async function createCryptoDocument(options: {
  uid: string;
  dek: StudioDek;
  phraseEntropy: Uint8Array;
  password?: string | null;
  now?: string;
}): Promise<StudioCryptoDocument> {
  const now = options.now || new Date().toISOString();
  const doc: StudioCryptoDocument = {
    version: E2EE_SCHEME_VERSION,
    generation: 1,
    createdAt: now,
    updatedAt: now,
    ...(await createKeyEnvelopes(options)),
  };
  return signCryptoDocumentMetadata(doc, options.uid, options.dek);
}

export type UnlockSecret = { password: string } | { phraseEntropy: Uint8Array };

async function openEnvelopes(
  envelopes: StudioKeyEnvelopes,
  uid: string,
  secret: UnlockSecret
): Promise<StudioDek> {
  if ('password' in secret) {
    if (!envelopes.wrappedDekPassword || !envelopes.kdf.password) {
      throw new VaultCryptoError('wrong-secret', 'No password envelope for this account');
    }
    const kek = await derivePasswordKek(secret.password, envelopes.kdf.password);
    return unwrapDek(envelopes.wrappedDekPassword, kek, uid, 'dek-password', envelopes.keyId);
  }
  const kek = await derivePhraseKek(secret.phraseEntropy, envelopes.kdf.phrase);
  return unwrapDek(envelopes.wrappedDekPhrase, kek, uid, 'dek-phrase', envelopes.keyId);
}

export interface UnlockedKeys {
  /** Clé à utiliser pour tout nouvel enregistrement. */
  active: StudioDek;
  /** Clés acceptées en lecture (clé active + clé en cours de remplacement pendant un rechiffrement). */
  ring: Map<string, CryptoKey>;
}

/**
 * Ouvre la DEK avec le mot de passe ou la phrase. Si un rechiffrement est en cours, l'ancien
 * comme le nouveau secret fonctionnent, et les deux clés sont renvoyées dans le trousseau.
 */
export async function unlockCryptoDocument(
  doc: StudioCryptoDocument,
  uid: string,
  secret: UnlockSecret
): Promise<UnlockedKeys> {
  assertCryptoDocument(doc);
  let current: StudioDek | null = null;
  let next: StudioDek | null = null;
  try {
    current = await openEnvelopes(doc, uid, secret);
  } catch (err) {
    if (!doc.rotation) throw err;
    next = await openEnvelopes(doc.rotation.next, uid, secret);
  }
  if (doc.rotation) {
    if (current) {
      if (!doc.rotation.wrappedNextDekByCurrent) {
        throw new VaultCryptoError(
          'wrong-secret',
          'Old secret has been revoked; unlock with the new secret'
        );
      }
      next = await unwrapDek(
        doc.rotation.wrappedNextDekByCurrent,
        current.key,
        uid,
        'dek-cross',
        doc.rotation.next.keyId
      );
    } else if (next) {
      current = await unwrapDek(
        doc.rotation.wrappedCurrentDekByNext,
        next.key,
        uid,
        'dek-cross',
        doc.keyId
      );
    }
  }
  const active = next || current!;
  const ring = new Map<string, CryptoKey>([[current!.keyId, current!.key]]);
  if (next) ring.set(next.keyId, next.key);
  if (doc.metadataAuth) {
    const valid = await verifyCryptoDocumentMetadata(doc, uid, ring);
    if (!valid) {
      throw new VaultCryptoError('corrupted', 'Crypto document metadata authentication failed');
    }
  }
  return { active, ring };
}

/** Rechiffre uniquement l'enveloppe mot de passe (changement ou réinitialisation du mot de passe). */
export async function rewrapPasswordEnvelope(
  doc: StudioCryptoDocument,
  uid: string,
  keys: UnlockedKeys,
  newPassword: string,
  now = new Date().toISOString()
): Promise<StudioCryptoDocument> {
  assertCryptoDocument(doc);
  const rewrap = async (envelopes: StudioKeyEnvelopes): Promise<StudioKeyEnvelopes> => {
    const key = keys.ring.get(envelopes.keyId);
    if (!key) throw new VaultCryptoError('wrong-secret', 'Key not available for this envelope');
    const params = newPasswordKdfParams();
    const kek = await derivePasswordKek(newPassword, params);
    return {
      ...envelopes,
      kdf: { ...envelopes.kdf, password: params },
      wrappedDekPassword: await wrapDek({ key, keyId: envelopes.keyId }, kek, uid, 'dek-password'),
    };
  };
  const updated: StudioCryptoDocument = {
    ...doc,
    ...(await rewrap(doc)),
    generation: (doc.generation ?? 0) + 1,
    updatedAt: now,
  };
  if (doc.rotation) {
    updated.rotation = { ...doc.rotation, next: await rewrap(doc.rotation.next) };
  }
  const signingKeyId = updated.rotation?.next.keyId || updated.keyId;
  const signingKey = keys.ring.get(signingKeyId) || keys.active.key;
  return signCryptoDocumentMetadata(updated, uid, { key: signingKey, keyId: signingKeyId });
}

/**
 * Prépare la réinitialisation de la phrase : nouvelle DEK, nouvelles enveloppes.
 * - `mode: 'convenience'` (par défaut) : publie `wrappedNextDekByCurrent` pour permettre la reprise avec l'ancien secret.
 * - `mode: 'revocation'` : révoque l'ancienne clé ; aucune enveloppe ouvrable par l'ancien secret n'est publiée.
 */
export async function prepareKeyRotation(options: {
  doc: StudioCryptoDocument;
  uid: string;
  current: StudioDek;
  next: StudioDek;
  nextPhraseEntropy: Uint8Array;
  password?: string | null;
  mode?: KeyRotationMode;
  now?: string;
}): Promise<StudioCryptoDocument> {
  const { doc, uid, current, next, nextPhraseEntropy, password } = options;
  const mode: KeyRotationMode = options.mode ?? 'convenience';
  assertCryptoDocument(doc);
  const now = options.now || new Date().toISOString();
  const rotation: StudioKeyRotation = {
    mode,
    startedAt: now,
    next: await createKeyEnvelopes({
      uid,
      dek: next,
      phraseEntropy: nextPhraseEntropy,
      password,
    }),
    wrappedCurrentDekByNext: await wrapDek(current, next.key, uid, 'dek-cross'),
  };
  if (mode === 'convenience') {
    rotation.wrappedNextDekByCurrent = await wrapDek(next, current.key, uid, 'dek-cross');
  }
  const prepared: StudioCryptoDocument = {
    ...doc,
    generation: (doc.generation ?? 0) + 1,
    updatedAt: now,
    rotation,
  };
  return signCryptoDocumentMetadata(prepared, uid, next);
}

/** Termine la rotation : seules les nouvelles enveloppes subsistent. */
export function finalizeKeyRotation(
  doc: StudioCryptoDocument,
  now = new Date().toISOString()
): StudioCryptoDocument {
  if (!doc.rotation) return doc;
  const { rotation, wrappedDekPassword: _p, metadataAuth: _m, ...rest } = doc;
  void _p;
  void _m;
  const next = rotation.next;
  const finalized: StudioCryptoDocument = {
    ...rest,
    generation: (doc.generation ?? 0) + 1,
    keyId: next.keyId,
    kdf: next.kdf,
    wrappedDekPhrase: next.wrappedDekPhrase,
    updatedAt: now,
  };
  if (next.wrappedDekPassword) finalized.wrappedDekPassword = next.wrappedDekPassword;
  return finalized;
}

export function assertCryptoDocument(doc: unknown): asserts doc is StudioCryptoDocument {
  const d = doc as StudioCryptoDocument | null;
  if (
    !d ||
    d.version !== E2EE_SCHEME_VERSION ||
    typeof d.keyId !== 'string' ||
    !d.wrappedDekPhrase ||
    typeof d.wrappedDekPhrase.iv !== 'string' ||
    typeof d.wrappedDekPhrase.ct !== 'string' ||
    !d.kdf?.phrase ||
    typeof d.updatedAt !== 'string' ||
    !Number.isFinite(Date.parse(d.updatedAt)) ||
    (d.generation !== undefined &&
      (typeof d.generation !== 'number' || !Number.isInteger(d.generation) || d.generation < 1)) ||
    (d.metadataAuth !== undefined &&
      (typeof d.metadataAuth?.iv !== 'string' || typeof d.metadataAuth?.ct !== 'string'))
  ) {
    throw new VaultCryptoError('corrupted', 'Invalid Studio crypto document');
  }
}

// ---------------------------------------------------------------------------
// Mémorisation optionnelle sur l'appareil (clé non extractible conservée dans IndexedDB)
// ---------------------------------------------------------------------------

export interface DeviceWrappedDek {
  kek: CryptoKey;
  blob: WrappedKeyBlob;
  keyId: string;
}

export async function wrapDekForDevice(dek: StudioDek, uid: string): Promise<DeviceWrappedDek> {
  const kek = (await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, [
    'wrapKey',
    'unwrapKey',
  ])) as CryptoKey;
  return { kek, blob: await wrapDek(dek, kek, uid, 'dek-device'), keyId: dek.keyId };
}

export async function unwrapDekFromDevice(
  stored: DeviceWrappedDek,
  uid: string,
  extractable = false
): Promise<StudioDek> {
  return unwrapDek(stored.blob, stored.kek, uid, 'dek-device', stored.keyId, extractable);
}

// ---------------------------------------------------------------------------
// Chiffrement des enregistrements : ENCv2:<keyId>:<base64(IV || CT || tag)>
// ---------------------------------------------------------------------------

/**
 * `context` identifie l'enregistrement (ex. `field_notes|<id>|<échéance>`) : il entre dans les données
 * associées, un texte chiffré copié dans un autre enregistrement ne se déchiffre plus. Sans contexte,
 * l'ancien format v2 est écrit (réservé aux appels qui ne connaissent pas l'enregistrement).
 */
export async function encryptRecordString(
  value: string,
  dek: StudioDek,
  uid: string,
  context?: string
): Promise<string> {
  if (!value) return value;
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
        additionalData: aad(
          uid,
          context ? `record3|${context}|${dek.keyId}` : `record|${dek.keyId}`
        ) as BufferSource,
      },
      dek.key,
      utf8Encoder.encode(value) as BufferSource
    )
  );
  const payload = new Uint8Array(iv.length + ct.length);
  payload.set(iv, 0);
  payload.set(ct, iv.length);
  return `${context ? RECORD_PREFIX_V3 : RECORD_PREFIX}${dek.keyId}:${bytesToBase64(payload)}`;
}

export type RecordSource = 'v3' | 'v2' | 'legacy' | 'plain' | 'failed';

export interface DecryptedValue {
  text: string;
  source: RecordSource;
  keyId?: string;
}

export async function decryptRecordString(
  value: string,
  ring: Map<string, CryptoKey>,
  uid: string,
  strictV2 = false,
  context?: string,
  strictV3 = false
): Promise<DecryptedValue> {
  if (typeof value !== 'string' || !value) return { text: value, source: 'v3' };
  const isV3 = value.startsWith(RECORD_PREFIX_V3);
  if (isV3 || value.startsWith(RECORD_PREFIX)) {
    // Une fois la migration ENCv3 achevée, les textes ENCv2 (non liés à un enregistrement) sont refusés.
    if (!isV3 && strictV3) return { text: UNREADABLE_PLACEHOLDER, source: 'failed' };
    // Un texte v3 ne s'ouvre que dans l'enregistrement auquel il est lié
    if (isV3 && !context) return { text: UNREADABLE_PLACEHOLDER, source: 'failed' };
    const rest = value.slice((isV3 ? RECORD_PREFIX_V3 : RECORD_PREFIX).length);
    const sep = rest.indexOf(':');
    const keyId = sep > 0 ? rest.slice(0, sep) : '';
    const key = ring.get(keyId);
    if (!key) return { text: UNREADABLE_PLACEHOLDER, source: 'failed', keyId };
    try {
      const payload = base64ToBytes(rest.slice(sep + 1));
      const plain = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: payload.subarray(0, 12) as BufferSource,
          additionalData: aad(
            uid,
            isV3 ? `record3|${context}|${keyId}` : `record|${keyId}`
          ) as BufferSource,
        },
        key,
        payload.subarray(12) as BufferSource
      );
      return { text: utf8Decoder.decode(plain), source: isV3 ? 'v3' : 'v2', keyId };
    } catch {
      return { text: UNREADABLE_PLACEHOLDER, source: 'failed', keyId };
    }
  }
  // Mode strict : après migration, refuse le texte en clair ou l'ancien ENCv1 injecté
  if (strictV2) {
    return { text: UNREADABLE_PLACEHOLDER, source: 'failed' };
  }
  if (isLegacyCiphertext(value)) {
    // Lecture de compatibilité de l'ancien schéma (voir studioCryptoLegacy.ts, point de retrait).
    const plain = await decryptLegacyString(value, uid);
    return plain === null
      ? { text: UNREADABLE_PLACEHOLDER, source: 'failed' }
      : { text: plain, source: 'legacy' };
  }
  return { text: value, source: 'plain' };
}

// ---------------------------------------------------------------------------
// Champs sensibles des dossiers, entités et reformulations
// ---------------------------------------------------------------------------

type StringMapper = (value: string) => Promise<string>;

async function mapOptional(
  value: string | undefined,
  fn: StringMapper
): Promise<string | undefined> {
  return value ? fn(value) : value;
}

export async function mapEntitiesSensitiveFields(
  entities: InvolvedEntity[] | undefined,
  fn: StringMapper
): Promise<InvolvedEntity[] | undefined> {
  if (!Array.isArray(entities)) return undefined;
  return Promise.all(
    entities.map(async (e) =>
      e && typeof e === 'object' ? { ...e, realName: await fn(String(e.realName || '')) } : e
    )
  );
}

export async function mapDossierSensitiveFields(
  dossier: Dossier,
  fn: StringMapper
): Promise<Dossier> {
  if (!dossier || typeof dossier !== 'object') return dossier;
  const [title, description, facts, content, location, tasks, logs, reports, customFields, tags] =
    await Promise.all([
      fn(dossier.title),
      dossier.description ? fn(dossier.description) : Promise.resolve(''),
      mapOptional(dossier.facts, fn),
      mapOptional(dossier.content, fn),
      mapOptional(dossier.location, fn),
      Promise.all(
        (Array.isArray(dossier.tasks) ? dossier.tasks : []).map(async (t) => ({
          ...t,
          title: await fn(t.title),
        }))
      ),
      Promise.all(
        (Array.isArray(dossier.logs) ? dossier.logs : []).map(async (l) => ({
          ...l,
          content: await fn(l.content),
          ...(l.authorName ? { authorName: await fn(l.authorName) } : {}),
        }))
      ),
      Promise.all(
        (Array.isArray(dossier.reports) ? dossier.reports : []).map(async (r) => ({
          ...r,
          title: await fn(r.title),
          text: await fn(r.text),
          ...(r.summary ? { summary: await fn(r.summary) } : {}),
          ...(r.involvedEntities
            ? { involvedEntities: await mapEntitiesSensitiveFields(r.involvedEntities, fn) }
            : {}),
        }))
      ),
      Array.isArray(dossier.customFields)
        ? Promise.all(
            dossier.customFields.map(async (cf) => ({
              ...cf,
              label: cf.label ? await fn(cf.label) : cf.label,
              value: cf.value ? await fn(cf.value) : cf.value,
            }))
          )
        : Promise.resolve(undefined),
      Array.isArray(dossier.tags)
        ? Promise.all(dossier.tags.map(async (tag) => (tag ? await fn(String(tag)) : tag)))
        : Promise.resolve(undefined),
    ]);

  let analysisSnapshot = dossier.analysisSnapshot;
  if (analysisSnapshot) {
    if (typeof analysisSnapshot === 'object') {
      // Pas de repli : si le chiffrement échoue, l'écriture échoue, le contenu ne part jamais en clair.
      analysisSnapshot = (await fn(JSON.stringify(analysisSnapshot))) as any;
    } else if (typeof analysisSnapshot === 'string') {
      const res = await fn(analysisSnapshot);
      if (res && (res.startsWith('ENCv3:') || res.startsWith('ENCv2:') || res.startsWith('ENC:'))) {
        analysisSnapshot = res as any;
      } else if (res) {
        analysisSnapshot = JSON.parse(res);
      }
    }
  }

  return {
    ...dossier,
    title,
    description,
    ...(facts ? { facts } : {}),
    ...(content ? { content } : {}),
    ...(location ? { location } : {}),
    tasks,
    logs,
    reports,
    ...(customFields ? { customFields } : {}),
    ...(tags ? { tags } : {}),
    ...(analysisSnapshot !== undefined ? { analysisSnapshot } : {}),
  };
}

export async function mapReformulationSensitiveFields(
  record: ReformulationRecord,
  fn: StringMapper
): Promise<ReformulationRecord> {
  if (!record || typeof record !== 'object') return record;
  return {
    ...record,
    originalText: await fn(record.originalText),
    reformulatedText: await fn(record.reformulatedText),
    ...(record.title ? { title: await fn(record.title) } : {}),
    ...(record.summary ? { summary: await fn(record.summary) } : {}),
    ...(record.stylePromptUsed ? { stylePromptUsed: await fn(record.stylePromptUsed) } : {}),
    ...(record.involvedEntities
      ? { involvedEntities: await mapEntitiesSensitiveFields(record.involvedEntities, fn) }
      : {}),
  };
}

export interface RecordKeys {
  uid: string;
  active: StudioDek;
  ring: Map<string, CryptoKey>;
  strictV2?: boolean;
  strictV3?: boolean;
  strictStylePrompt?: boolean;
}

export interface DecryptStats {
  v3: number;
  /** Ancien format ENCv2 (non lié à l'enregistrement) : lisible, à réécrire en v3. */
  v2: number;
  legacy: number;
  plain: number;
  failed: number;
  /** Champs chiffrés avec une autre clé que la clé active (rotation en cours). */
  staleKey: number;
}

function newStats(): DecryptStats {
  return { v3: 0, v2: 0, legacy: 0, plain: 0, failed: 0, staleKey: 0 };
}

/** Indique si l'enregistrement doit être réécrit avec la clé active (migration ou rotation). */
export function needsReencryption(stats: DecryptStats): boolean {
  return stats.failed === 0 && stats.v2 + stats.legacy + stats.plain + stats.staleKey > 0;
}

function decryptingMapper(keys: RecordKeys, stats: DecryptStats, context?: string): StringMapper {
  return async (value) => {
    const res = await decryptRecordString(
      value,
      keys.ring,
      keys.uid,
      Boolean(keys.strictV2),
      context,
      Boolean(keys.strictV3)
    );
    if (value) stats[res.source]++;
    if (
      (res.source === 'v3' || res.source === 'v2') &&
      res.keyId &&
      res.keyId !== keys.active.keyId
    )
      stats.staleKey++;
    return res.text;
  };
}

function encryptingMapper(keys: RecordKeys, context?: string): StringMapper {
  return (value) => encryptRecordString(value, keys.active, keys.uid, context);
}

/** Lie les textes chiffrés à leur enregistrement : collection, identifiant et, si elle existe, l'échéance. */
export function recordContext(
  collection: string,
  id: unknown,
  expiresAt?: unknown
): string | undefined {
  if (typeof id !== 'string' || !id) return undefined;
  const expiry =
    typeof expiresAt === 'number' || typeof expiresAt === 'string' ? `|${expiresAt}` : '';
  return `${collection}|${id}${expiry}`;
}

export async function encryptDossierForStorage(
  dossier: Dossier,
  keys: RecordKeys
): Promise<Dossier> {
  const bounded: Dossier = {
    ...dossier,
    reports: (dossier.reports || []).map((r) =>
      r.involvedEntities
        ? {
            ...r,
            involvedEntities: r.involvedEntities.map((e) => ({
              ...e,
              realName: String(e.realName || '').slice(0, 80),
            })),
          }
        : r
    ),
  };
  return mapDossierSensitiveFields(
    bounded,
    encryptingMapper(keys, recordContext('dossiers', dossier.id))
  );
}

export async function decryptDossierFromStorage(
  dossier: Dossier,
  keys: RecordKeys
): Promise<{ value: Dossier; stats: DecryptStats }> {
  const stats = newStats();
  const value = await mapDossierSensitiveFields(
    dossier,
    decryptingMapper(keys, stats, recordContext('dossiers', dossier?.id))
  );
  return { value, stats };
}

export async function encryptReformulationForStorage(
  record: ReformulationRecord,
  keys: RecordKeys
): Promise<ReformulationRecord> {
  return mapReformulationSensitiveFields(
    record,
    encryptingMapper(keys, recordContext('reformulations', record.id))
  );
}

export async function decryptReformulationFromStorage(
  record: ReformulationRecord,
  keys: RecordKeys
): Promise<{ value: ReformulationRecord; stats: DecryptStats }> {
  const stats = newStats();
  const value = await mapReformulationSensitiveFields(
    record,
    decryptingMapper(keys, stats, recordContext('reformulations', record?.id))
  );
  return { value, stats };
}

// ---------------------------------------------------------------------------
// Notes de terrain : tout le contenu est chiffré d'un bloc
// ---------------------------------------------------------------------------

/** Champs d'une note lisibles par la base (tri, rétention, lien vers le dossier). */
const FIELD_NOTE_PLAIN_KEYS = [
  'id',
  'reference',
  'dossierId',
  'createdAt',
  'updatedAt',
  'expiresAt',
] as const;

/** Forme stockée d'une note : métadonnées en clair, contenu dans `payload`. */
export interface StoredFieldNote {
  id: string;
  reference: string;
  dossierId?: string;
  createdAt: string;
  updatedAt: string;
  expiresAt: number;
  payload: string;
}

export async function encryptFieldNoteForStorage(
  note: FieldNote,
  keys: RecordKeys
): Promise<StoredFieldNote> {
  const content: Record<string, unknown> = { ...note };
  const stored: Record<string, unknown> = {};
  for (const key of FIELD_NOTE_PLAIN_KEYS) {
    if (content[key] !== undefined) stored[key] = content[key];
    delete content[key];
  }
  stored.payload = await encryptingMapper(
    keys,
    recordContext('field_notes', note.id, note.expiresAt)
  )(JSON.stringify(content));
  return stored as unknown as StoredFieldNote;
}

export async function decryptFieldNoteFromStorage(
  stored: StoredFieldNote,
  keys: RecordKeys
): Promise<{ value: FieldNote | null; stats: DecryptStats }> {
  const stats = newStats();
  const text = await decryptingMapper(
    keys,
    stats,
    recordContext('field_notes', stored?.id, stored?.expiresAt)
  )(String(stored?.payload || ''));
  if (stats.failed > 0 || !text) return { value: null, stats };
  try {
    const content = JSON.parse(text) as Partial<FieldNote>;
    const value: FieldNote = {
      eventAt: '',
      location: '',
      identities: [],
      vehicles: [],
      text: '',
      ...content,
      id: stored.id,
      reference: stored.reference,
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
      expiresAt: stored.expiresAt,
      ...(stored.dossierId ? { dossierId: stored.dossierId } : {}),
    };
    return { value, stats };
  } catch {
    stats.failed++;
    return { value: null, stats };
  }
}

// ---------------------------------------------------------------------------
// Analyses juridiques : tout le contenu sensible est chiffré dans encryptedPayload
// ---------------------------------------------------------------------------

export async function encryptAnalysisForStorage(
  record: AnalysisRecord,
  keys: RecordKeys
): Promise<AnalysisRecord> {
  const sensitive = {
    situation: String(record.situation || '').slice(0, 24000),
    data: record.data || {},
    selectedClarification: record.selectedClarification || undefined,
    followUpExchanges: record.followUpExchanges || undefined,
    defenseAnalysis: record.defenseAnalysis || undefined,
    compendiumCheck: record.compendiumCheck || (record.data as any)?.compendiumCheck || undefined,
    groundingSources: record.groundingSources || undefined,
  };
  const encryptedPayload = await encryptingMapper(
    keys,
    recordContext('analyses', record.id, record.expiresAt)
  )(JSON.stringify(sensitive));
  return {
    id: record.id,
    userId: keys.uid,
    timestamp: record.timestamp,
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    language: record.language,
    canton: record.canton || undefined,
    situation: '',
    data: {} as any,
    encryptedPayload,
    isPro: record.isPro,
    dossierId: record.dossierId || undefined,
    noteId: record.noteId || undefined,
  };
}

export async function decryptAnalysisFromStorage(
  stored: AnalysisRecord,
  keys: RecordKeys
): Promise<{ value: AnalysisRecord | null; stats: DecryptStats }> {
  const stats = newStats();
  if (!stored || typeof stored !== 'object') {
    stats.failed++;
    return { value: null, stats };
  }
  if (stored.encryptedPayload) {
    const text = await decryptingMapper(
      keys,
      stats,
      recordContext('analyses', stored.id, stored.expiresAt)
    )(String(stored.encryptedPayload));
    if (stats.failed > 0 || !text) return { value: null, stats };
    try {
      const sensitive = JSON.parse(text);
      const { userEmail: _e, userDisplayName: _d, ...restStored } = stored;
      const { userEmail: _se, userDisplayName: _sd, ...restSensitive } = sensitive || {};
      return {
        value: {
          ...restStored,
          ...restSensitive,
          id: stored.id,
          userId: stored.userId || keys.uid,
        },
        stats,
      };
    } catch {
      stats.failed++;
      return { value: null, stats };
    }
  }
  // Enregistrement hérité en clair : refusé en mode strict (après migration)
  if (keys.strictV2 || keys.strictV3) {
    stats.failed++;
    return { value: null, stats };
  }
  stats.plain++;
  const { userEmail: _e, userDisplayName: _d, ...cleanPlain } = stored;
  return {
    value: {
      ...cleanPlain,
      userId: stored.userId || keys.uid,
    },
    stats,
  };
}

// ---------------------------------------------------------------------------
// Repères cartographiques (landmarks) : tout le contenu est chiffré dans payload
// ---------------------------------------------------------------------------

export interface StoredLandmark {
  id: string;
  userId: string;
  timestamp: number;
  payload: string;
}

export async function encryptLandmarkForStorage(
  landmark: SavedLocation,
  keys: RecordKeys
): Promise<StoredLandmark> {
  const content = {
    title: landmark.title,
    notes: landmark.notes ? landmark.notes.slice(0, 500) : undefined,
    location: landmark.location,
  };
  const payload = await encryptingMapper(
    keys,
    recordContext('landmarks', landmark.id)
  )(JSON.stringify(content));
  return {
    id: landmark.id,
    userId: keys.uid,
    timestamp: landmark.timestamp || Date.now(),
    payload,
  };
}

export async function decryptLandmarkFromStorage(
  stored: Record<string, any>,
  keys: RecordKeys
): Promise<{ value: SavedLocation | null; stats: DecryptStats }> {
  const stats = newStats();
  if (!stored || typeof stored !== 'object') {
    stats.failed++;
    return { value: null, stats };
  }
  if (typeof stored.payload === 'string' && stored.payload.length > 0) {
    const text = await decryptingMapper(
      keys,
      stats,
      recordContext('landmarks', stored.id)
    )(stored.payload);
    if (stats.failed > 0 || !text) return { value: null, stats };
    try {
      const content = JSON.parse(text);
      return {
        value: {
          id: stored.id,
          timestamp: stored.timestamp || Date.now(),
          title: content.title || '',
          notes: content.notes,
          location: content.location,
          userId: stored.userId || keys.uid,
          syncedToCloud: true,
        },
        stats,
      };
    } catch {
      stats.failed++;
      return { value: null, stats };
    }
  }
  // Repère hérité en clair : refusé en mode strict (après migration)
  if (keys.strictV2 || keys.strictV3) {
    stats.failed++;
    return { value: null, stats };
  }
  if (stored.location) {
    stats.plain++;
    return {
      value: {
        id: stored.id,
        timestamp: stored.timestamp || Date.now(),
        title: stored.title || '',
        notes: stored.notes,
        location: stored.location,
        userId: stored.userId || keys.uid,
        syncedToCloud: true,
      },
      stats,
    };
  }
  stats.failed++;
  return { value: null, stats };
}

// ---------------------------------------------------------------------------
// Consigne de style (« Mon style », champ users.writingStylePrompt) : ENCv3 lié à users|<uid>
// ---------------------------------------------------------------------------

export async function encryptWritingStyleForStorage(
  stylePrompt: string,
  keys: RecordKeys
): Promise<string> {
  const bounded = stylePrompt.slice(0, 8000);
  if (!bounded) return '';
  return encryptingMapper(keys, recordContext('users', keys.uid))(bounded);
}

export async function decryptWritingStyleFromStorage(
  stored: string,
  keys: RecordKeys
): Promise<{ value: string | null; stats: DecryptStats }> {
  const stats = newStats();
  if (!stored) return { value: null, stats };
  // Tant que stylePromptEncryptedAt n'est pas posé, une valeur préexistante en clair est acceptée
  // et comptée dans stats.plain pour être réécrite en ENCv3 ; une fois migrée, le clair et ENCv2 sont refusés.
  const strict = Boolean(keys.strictStylePrompt);
  const res = await decryptRecordString(
    stored,
    keys.ring,
    keys.uid,
    strict,
    recordContext('users', keys.uid),
    strict
  );
  if (stored) stats[res.source]++;
  if ((res.source === 'v3' || res.source === 'v2') && res.keyId && res.keyId !== keys.active.keyId)
    stats.staleKey++;
  if (stats.failed > 0) return { value: null, stats };
  return { value: res.text || null, stats };
}
