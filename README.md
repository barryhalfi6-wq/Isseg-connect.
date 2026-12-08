# ISSEG Connect — PWA Universitaire Officielle

Plateforme éducative et réseau social académique de l'**Institut Supérieur des Sciences de l'Éducation de Guinée (ISSEG)** — Campus de Lambanyi, Ratoma, Conakry.

## Fonctionnalités Clés

- **Architecture Full-Stack PWA** : React + Vite + TypeScript + Express (`server.ts`) + Service Worker Network-First (`public/sw.js`) + Manifest installable (`public/manifest.json`).
- **Authentification Multi-Appareils & Google OAuth** : Connexion par Email, par Matricule étudiant (`matricule_index`), ou par compte Google/Gmail avec vérification email et réinitialisation de mot de passe.
- **Sécurité & Contrôle d'Accès (RBAC)** :
  - Rôles gérés côté Firestore (`firestore.rules`) et backend (`server.ts`) : `super_admin` (`barryhalfi6@gmail.com`), `admin`, `teacher`, `student`.
  - Moteur IA (`gemini-4-hydrogen` via `@google/genai`) et recherche web strictement réservés aux administrateurs.
  - Validation de carte unique d'étudiant et scan biométrique facial protégés par jeton Firebase.
- **Espaces Académiques Temps Réel** : Fil d'actualité campus, Stories éphémères 16h, Groupes d'étude, Messagerie directe synchronisée, Bibliothèque de cours, Carnets de stage et Console d'administration.

## Démarrage Local

```bash
npm install
cp .env.example .env
# Renseignez GEMINI_API_KEY dans .env
npm run dev
```

Application servie sur `http://localhost:3000`.
Pour compiler pour la production :

```bash
npm run build
```

## Installation Mobile & APK

Consultez `public/GUIDE_INSTALLATION_APK.md` pour l'installation directe en PWA (Android Chrome / iPhone Safari) ou la génération d'un fichier `.apk` via PWABuilder / Bubblewrap.
