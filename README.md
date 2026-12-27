# Vault

Password manager propio: web en Apps Script + Google Sheet con datos cifrados.
El cifrado (PBKDF2-SHA256 + AES-GCM) ocurre en el navegador.

## Publicar
1. Crea un repo **privado** `vault` en GitHub y sube estos archivos.
2. Activa la API de Apps Script en https://script.google.com/home/usersettings
3. En la carpeta del proyecto:

       npm install -g @google/clasp
       clasp login
       clasp create --type standalone --title Vault
       git checkout -- appsscript.json   # clasp create puede sobrescribirlo
       clasp push -f
       clasp deploy

4. `clasp open-script` (o `clasp open` en versiones antiguas) > Deploy > Manage deployments:
   abre la URL de la web app y autoriza. Debe decir "Only myself".

El Sheet `Vault` se crea solo la primera vez que abres la web.

## Actualizar
    clasp push -f && clasp deploy -i <deploymentId>

## Reglas
- No subas contraseñas, `.clasp.json` ni `.clasprc.json` al repo.
- No publiques desde GitHub Actions: quien entre a tu GitHub podría cambiar la web.
- Si olvidas la maestra, los datos no se recuperan.
- Activa la verificación en dos pasos en Google y GitHub.

## Recordatorio de rotación
Después de subir el código, abre el editor de Apps Script, elige la función `setup`, pulsa Run y autoriza. Crea una revisión diaria (9 h) que envía un correo con la cantidad de entradas por rotar (sin nombres).
