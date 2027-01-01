# Relais d'annuaire (API de vérification, réseau interne)

Petite API HTTPS qui dit au honeypot si un compte existe, si le mot de passe saisi est valide et, si vous
l'activez, désactive le compte. **Elle s'installe sur le réseau interne, jamais en DMZ.** Le honeypot n'a que
son adresse, sa clé et son certificat.

Elle ne parle pas LDAP : elle appelle une **API d'annuaire** HTTPS que vous devez avoir (contrat au chapitre 8
du [guide](../docs/GUIDE.md)).

## Mise en œuvre

Sur un serveur Linux interne avec Docker, Git et OpenSSL :

```bash
git clone https://github.com/Ivry94/HoneyPot.git && cd HoneyPot/ad-broker
cp config.example.json config.json && touch ad-broker.log
openssl rand -hex 32                          # la clé du relais, à mettre dans brokerToken
```

Dans `config.json` : `apm.url` et `apm.key` (votre API d'annuaire), `brokerToken`, `allowFrom` (adresse du
honeypot).

Si le certificat de votre API d'annuaire est auto-signé ou vient d'une autorité interne, copiez-le dans
`certs/annuaire.crt` et ajoutez `"caFile": "certs/annuaire.crt"` dans `apm`. Ne désactivez pas la vérification.

```bash
./creer-certificat.sh 10.0.0.20               # adresse par laquelle le honeypot joint le relais
sudo chown -R 1000:1000 config.json ad-broker.log certs && sudo chmod 600 config.json ad-broker.log
# décommentez « user: "1000:1000" » dans docker-compose.yml
docker compose up -d --build && docker compose logs --tail 20
```

**Pare-feu** : une seule règle, du honeypot vers ce serveur, TCP 8099.

**Sur le honeypot**, dans son dossier, copiez le certificat (`certs/relais.crt`, jamais la clé) :

```bash
docker compose cp relais.crt honeypot:/app/data/relais.crt
curl --cacert relais.crt https://10.0.0.20:8099/healthz     # {"ok":true}
```

Puis dans la console : Paramètres, « Vérification dans l'annuaire » : `https://10.0.0.20:8099` et la clé.

## À savoir

- `allowFrom` contient l'adresse **telle que le relais la voit** : derrière un pare-feu qui traduit les adresses, ce
  n'est pas celle du honeypot. Elle apparaît dans `ad-broker.log` à la première demande refusée.
- Sans HTTPS le relais ne démarre pas, et le honeypot refuse une adresse en `http` (sauf essai sur la machine même).
- Le certificat dure 2 ans. Pour le renouveler : supprimez `certs/`, relancez le script, redémarrez, recopiez.
- Journal des demandes : `ad-broker.log`. La désactivation est éteinte et en simulation tant que `disable` n'est
  pas réglé.
