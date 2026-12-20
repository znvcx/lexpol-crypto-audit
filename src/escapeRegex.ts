/** Échappe les caractères spéciaux d'une chaîne pour l'insérer dans une expression régulière. */
export const escapeRegex = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
