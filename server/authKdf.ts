import crypto from 'crypto';
import { getPbAdmin } from './pocketbase';
import { AUTH_KDF_VERSION, AUTH_SALT_BYTES, isAuthSalt } from '../../src/utils/authKdf';

/**
 * Paramètres de dérivation du secret d'authentification (voir src/utils/authKdf.ts).
 *
 * Le navigateur dérive le secret avec le sel renvoyé et n'envoie que lui. Une adresse inconnue
 * et un compte sans sel (anciens comptes, plus aucun en service) reçoivent la même réponse : un
 * sel fictif, stable pour une même adresse. La réponse ne révèle donc jamais si un compte existe.
 */
export type PreloginParams = { version: typeof AUTH_KDF_VERSION; salt: string };

const FAKE_SALT_KEY = crypto
  .createHash('sha256')
  .update(`lexpol.ch/prelogin|${process.env.APP_SECRET || 'lexpol-dev-prelogin-only'}`)
  .digest();

/** Sel fictif d'une adresse sans compte : déterministe, indiscernable d'un vrai sel. */
export function fakeAuthSalt(email: string): string {
  return crypto
    .createHmac('sha256', FAKE_SALT_KEY)
    .update(email)
    .digest()
    .subarray(0, AUTH_SALT_BYTES)
    .toString('base64url');
}

/**
 * Paramètres de connexion d'une adresse. La recherche est exacte, comme celle de PocketBase à la
 * connexion (qui distingue les majuscules) : le sel renvoyé est celui du compte que PocketBase
 * ouvrira avec cette même adresse.
 */
export async function getPreloginParams(email: string): Promise<PreloginParams> {
  const pb = await getPbAdmin();
  const found = await pb.collection('users').getList(1, 1, {
    filter: pb.filter('email = {:email}', { email }),
    fields: 'id,authSalt',
    skipTotal: true,
  });
  const record = found.items[0] as { id?: string; authSalt?: string } | undefined;
  if (record?.id) {
    const saltFound = await pb
      .collection('auth_salts')
      .getList(1, 1, {
        filter: pb.filter('user = {:uid}', { uid: record.id }),
        fields: 'authSalt',
        skipTotal: true,
      })
      .catch(() => null);
    const saltRecord = saltFound?.items[0] as { authSalt?: string } | undefined;
    if (saltRecord && isAuthSalt(saltRecord.authSalt)) {
      return { version: AUTH_KDF_VERSION, salt: saltRecord.authSalt };
    }
    if (isAuthSalt(record.authSalt)) {
      return { version: AUTH_KDF_VERSION, salt: record.authSalt };
    }
  }
  // Adresse inconnue, ou compte sans sel : même réponse, pour ne pas révéler l'existence du compte.
  return { version: AUTH_KDF_VERSION, salt: fakeAuthSalt(email) };
}
