/**
 * Déverrouillage biométrique local du coffre E2EE (WebAuthn / Passkey / TouchID / FaceID / Windows Hello).
 *
 * Architecture Zero-Knowledge :
 * 1. L'utilisateur active le déverrouillage biométrique sur son appareil alors que son coffre est ouvert.
 * 2. Le navigateur crée un identifiant WebAuthn lié à l'authenticator matériel de l'appareil
 *    (`authenticatorAttachment: 'platform'`, `userVerification: 'required'`).
 * 3. Le navigateur crée un identifiant WebAuthn lié à l'authenticator matériel de l'appareil
 *    (`authenticatorAttachment: 'platform'`, `userVerification: 'required'`).
 * 4. La clé maître E2EE (DEK) est chiffrée (AES-GCM 256) par une clé dérivée de la sortie matérielle
 *    `prf` (HKDF-SHA256) et liée cryptographiquement (AAD) au `credentialId`, à l'UID et au `keyId`.
 *    Si la création de l'identifiant ne renvoie pas de sortie `prf`, une assertion est tentée pour
 *    l'évaluer ; sans résultat `prf` utilisable, l'enrôlement est refusé (aucun repli non lié à PRF).
 * 5. À la déconnexion complète (`logoutUser`) ou à une rotation de clé, l'enveloppe biométrique est purgée.
 */
import {
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  StudioDek,
  WrappedKeyBlob,
} from './studioE2ee';
import { deviceStoreDelete, deviceStoreGet, deviceStoreSet } from './vaultDeviceStore';

export const BIOMETRIC_DEK_PREFIX = 'biometric:';
const PRF_HKDF_INFO = 'lexpol-studio-webauthn-prf-kek-v2';
const utf8Encoder = new TextEncoder();

/** Résultat de l'extension WebAuthn PRF (absent des types DOM selon la version de TypeScript). */
interface PrfExtensionResults {
  prf?: { results?: { first?: ArrayBuffer } };
}

function getPrfFirst(credential: PublicKeyCredential): ArrayBuffer | undefined {
  const extResults = (credential.getClientExtensionResults?.() || {}) as PrfExtensionResults;
  return extResults.prf?.results?.first;
}

export interface BiometricVaultRecord {
  credentialId: string;
  prfSupported: true;
  prfSalt: string;
  /** La DEK est chiffrée par la sortie PRF matérielle. */
  prfBlob: WrappedKeyBlob;
  keyId: string;
  createdAt: string;
}

function isValidPrfRecord(rec: unknown): rec is BiometricVaultRecord {
  if (!rec || typeof rec !== 'object') return false;
  const r = rec as Partial<BiometricVaultRecord>;
  return Boolean(
    r.credentialId &&
      r.prfSupported === true &&
      r.prfSalt &&
      r.prfBlob?.iv &&
      r.prfBlob?.ct &&
      r.keyId
  );
}

function biometricStorageKey(uid: string): string {
  return `${BIOMETRIC_DEK_PREFIX}${uid}`;
}

/** Vérifie si l'appareil supporte un capteur biométrique de plateforme (TouchID, FaceID, Windows Hello, Android Biometrics). */
export async function isBiometricUnlockSupported(): Promise<boolean> {
  if (typeof window === 'undefined' || !window.PublicKeyCredential) return false;
  try {
    if (typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === 'function') {
      return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    }
    return false;
  } catch {
    return false;
  }
}

/** Indique si un verrou biométrique est configuré sur cet appareil pour ce compte. */
export async function hasBiometricVaultEnrollment(
  uid: string | null | undefined
): Promise<boolean> {
  if (!uid) return false;
  try {
    const key = biometricStorageKey(uid);
    const rec = await deviceStoreGet<unknown>(key);
    if (!rec) return false;
    if (!isValidPrfRecord(rec)) {
      await deviceStoreDelete(key).catch(() => undefined);
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function derivePrfKek(prfOutput: ArrayBuffer, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: utf8Encoder.encode(PRF_HKDF_INFO) as BufferSource,
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['wrapKey', 'unwrapKey']
  );
}

function prfAad(uid: string, credentialId: string, keyId: string): BufferSource {
  return utf8Encoder.encode(
    `lexpol.ch/studio-biometric-prf|v2|${uid}|${credentialId}|${keyId}`
  ) as BufferSource;
}

/**
 * Enrôle le déverrouillage biométrique (TouchID / FaceID / Windows Hello) sur l'appareil courant.
 */
export async function enrollBiometricVaultUnlock(
  uid: string,
  email: string,
  dek: StudioDek
): Promise<boolean> {
  if (!(await isBiometricUnlockSupported())) {
    throw new Error('BIOMETRIC_UNSUPPORTED');
  }

  const challenge = randomBytes(32);
  const prfSalt = randomBytes(32);
  const userIdBytes = utf8Encoder.encode(uid.slice(0, 64));

  const createOptions: CredentialCreationOptions = {
    publicKey: {
      challenge: challenge as BufferSource,
      rp: {
        name: 'LexPol.ch (Coffre Zero-Knowledge)',
        id: window.location.hostname,
      },
      user: {
        id: userIdBytes as BufferSource,
        name: email || uid,
        displayName: email || 'Agent LexPol',
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 }, // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60000,
      extensions: {
        prf: {
          eval: {
            first: prfSalt as BufferSource,
          },
        },
      } as any,
    },
  };

  const cred = (await navigator.credentials.create(createOptions)) as PublicKeyCredential | null;
  if (!cred) throw new Error('BIOMETRIC_CANCELLED');

  const credentialId = bytesToBase64(new Uint8Array(cred.rawId));
  let prfFirst = getPrfFirst(cred);

  // Certains navigateurs/authentificateurs n'évaluent PRF qu'à l'assertion (get) et non à la création.
  if (!prfFirst || prfFirst.byteLength < 32) {
    const evalAssertion = (await navigator.credentials.get({
      publicKey: {
        challenge: randomBytes(32) as BufferSource,
        rpId: window.location.hostname,
        allowCredentials: [
          {
            type: 'public-key',
            id: cred.rawId,
            transports: ['internal'],
          },
        ],
        userVerification: 'required',
        timeout: 60000,
        extensions: {
          prf: {
            eval: {
              first: prfSalt as BufferSource,
            },
          },
        } as any,
      },
    })) as PublicKeyCredential | null;
    if (!evalAssertion) throw new Error('BIOMETRIC_CANCELLED');
    prfFirst = getPrfFirst(evalAssertion);
  }

  if (!prfFirst || prfFirst.byteLength < 32) {
    throw new Error('BIOMETRIC_PRF_UNSUPPORTED');
  }

  const kek = await derivePrfKek(prfFirst, prfSalt);
  const iv = randomBytes(12);
  const wrapped = await crypto.subtle.wrapKey('raw', dek.key, kek, {
    name: 'AES-GCM',
    iv: iv as BufferSource,
    additionalData: prfAad(uid, credentialId, dek.keyId),
  });
  const record: BiometricVaultRecord = {
    credentialId,
    prfSupported: true,
    prfSalt: bytesToBase64(prfSalt),
    prfBlob: {
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(wrapped)),
    },
    keyId: dek.keyId,
    createdAt: new Date().toISOString(),
  };
  await deviceStoreSet(biometricStorageKey(uid), record);
  return true;
}

/**
 * Déverrouille la clé maître E2EE (DEK) après vérification biométrique locale (TouchID / FaceID / Windows Hello).
 */
export async function unlockDekWithBiometrics(
  uid: string,
  extractable = false
): Promise<StudioDek> {
  const key = biometricStorageKey(uid);
  const record = await deviceStoreGet<unknown>(key);
  if (!record) {
    throw new Error('BIOMETRIC_NOT_ENROLLED');
  }
  if (!isValidPrfRecord(record)) {
    await deviceStoreDelete(key).catch(() => undefined);
    throw new Error('BIOMETRIC_PRF_UNSUPPORTED');
  }

  const challenge = randomBytes(32);
  const credIdBytes = base64ToBytes(record.credentialId);
  const prfSalt = base64ToBytes(record.prfSalt);

  const getOptions: CredentialRequestOptions = {
    publicKey: {
      challenge: challenge as BufferSource,
      rpId: window.location.hostname,
      allowCredentials: [
        {
          type: 'public-key',
          id: credIdBytes as BufferSource,
          transports: ['internal'],
        },
      ],
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: {
          eval: {
            first: prfSalt as BufferSource,
          },
        },
      } as any,
    },
  };

  const assertion = (await navigator.credentials.get(getOptions)) as PublicKeyCredential | null;
  if (!assertion) {
    throw new Error('BIOMETRIC_CANCELLED');
  }

  const prfFirst = getPrfFirst(assertion);
  if (!prfFirst || prfFirst.byteLength < 32) throw new Error('BIOMETRIC_PRF_FAILED');
  const kek = await derivePrfKek(prfFirst, prfSalt);
  const unwrappedKey = await crypto.subtle.unwrapKey(
    'raw',
    base64ToBytes(record.prfBlob.ct) as BufferSource,
    kek,
    {
      name: 'AES-GCM',
      iv: base64ToBytes(record.prfBlob.iv) as BufferSource,
      additionalData: prfAad(uid, record.credentialId, record.keyId),
    },
    { name: 'AES-GCM', length: 256 },
    extractable,
    ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
  );
  return { key: unwrappedKey, keyId: record.keyId };
}

/** Supprime l'enrôlement biométrique sur cet appareil pour ce compte. */
export async function removeBiometricVaultUnlock(uid: string): Promise<void> {
  await deviceStoreDelete(biometricStorageKey(uid));
}
