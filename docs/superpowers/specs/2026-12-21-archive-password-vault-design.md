# Bóveda de contraseñas de archivos comprimidos — diseño

Fecha: 2026-12-21 · Rama: `custom`

## Para qué

Hoy rustyfiles recuerda la contraseña de un archivo cifrado (zip, 7z, rar) solo mientras el programa está abierto, en
memoria (`crates/rf-app/src/archive_view.rs`, `PASSWORDS`). Cada vez que se vuelve a abrir el programa hay que teclearla
otra vez. La bóveda guarda esas contraseñas en disco, cifradas, para no volver a escribirlas, **sin que el programa pruebe
contraseñas por su cuenta**: solo usa sola la que el usuario asignó a una ruta; el resto las elige él a mano.

## Objetivos

- Guardar contraseñas en disco, cifradas para el usuario de Windows (DPAPI).
- Asignar una contraseña a una ruta (un archivo o una carpeta) para que se use sola al abrir o extraer.
- En el cuadro de contraseña, elegir a mano entre las guardadas.
- Administrarlas (ver, añadir, editar, borrar) desde Ajustes.

## Fuera de alcance

- Probar automáticamente todas las contraseñas guardadas (decisión explícita del usuario).
- Fuerza bruta, diccionarios, sincronización entre equipos, importar/exportar.
- macOS y Linux: sin DPAPI, la función no aparece allí (`crates/rf-mac` no se toca).
- Un add-on externo: es una función integrada (decisión del usuario; los add-ons de `addons.rs` son programas aparte sin
  forma de entrar en el cuadro de contraseña).

## Lo que haría que fracase aunque funcione

- Que una contraseña quede en texto plano en disco, en un log, en el historial o en un mensaje de error.
- Que el programa pruebe contraseñas que el usuario no asignó a esa ruta.
- Que algo de disco o de DPAPI corra en el hilo de la interfaz y la congele.
- Que la bóveda se encienda sola: viene apagada.
- Que un archivo de bóveda que no se puede descifrar se sobrescriba y se pierda.

## Enfoques considerados

- **A. Ampliar el cuadro de contraseña actual + archivo propio cifrado con DPAPI (elegido).** Todo en un cuadro:
  desplegable de guardadas, casillas de guardar y asignar ruta. Requiere una variante del diálogo, porque
  `prompt::show_secret` solo tiene campo y botones.
- B. Botón "Bóveda…" que abre un segundo diálogo (`prompt::pick_rich`). Menos código, pero dos ventanas seguidas.
- C. Administrador de credenciales de Windows. Etiquetas y rutas quedarían forzadas en el nombre de cada credencial, y
  se edita peor desde Ajustes.

El usuario eligió A.

## Comportamiento

### Ajuste

- Nuevo ajuste `archive_password_vault: bool` en `rf-settings`, **apagado por defecto**. Se añade a las listas de
  `settings_reset.rs` junto a `archive_remember_passwords` (sección `FilesArchives`).
- Tarjeta en Ajustes → Archivos comprimidos, justo debajo de "recordar contraseñas durante la sesión"
  (`settings_view.rs`, cerca de `archive-remember-pw`): interruptor "Guardar contraseñas de archivos en una bóveda
  cifrada" y botón "Administrar…".
- Apagado = la bóveda no se lee ni se escribe, y ni el desplegable ni las casillas aparecen. El archivo **no** se borra
  al apagarlo (decisión mía: apagar no debe destruir datos). Para borrarlo está "Borrar todas" en el administrador,
  con confirmación.
- Solo en Windows (`cfg(windows)`). En otros sistemas la tarjeta no aparece.

### Almacenamiento

- Archivo `archive-passwords.bin` en la carpeta de configuración (la de `rf-settings`, que respeta
  `RUSTYFILES_CONFIG_DIR` y la copia portable).
- Contenido: JSON con `version` y `entries: [{ id, label, password, routes: [{ path, kind: "file" | "folder" }] }]`,
  cifrado **entero** con `CryptProtectData` (ámbito del usuario actual, `CRYPTPROTECT_UI_FORBIDDEN`). Se descifra con
  `CryptUnprotectData`. La feature `Win32_Security_Cryptography` ya está en el `Cargo.toml` raíz: no hay dependencias
  nuevas.
- Envoltorio DPAPI en `rf-win` (por ejemplo `rf_win::secret::{protect, unprotect}`). El modelo, la búsqueda por ruta y
  la escritura van en un módulo nuevo de `rf-app` (por ejemplo `archive_vault.rs`).
- Escritura atómica: archivo temporal + renombrar.
- Si el archivo existe pero no se puede descifrar ni leer (otro usuario, otro equipo, dañado): la bóveda se trata como
  vacía en esta sesión, **no se sobrescribe**, y el administrador muestra un aviso con la opción "Empezar de nuevo",
  que renombra el viejo a `.bak`.
- Se carga una vez, en segundo plano, la primera vez que hace falta, y se guarda en memoria mientras el ajuste está
  encendido.

### Prueba automática (solo rutas asignadas)

Cuando un archivo pide contraseña y no hay ninguna en memoria para él (las entradas son `password_gate` y
`needs_password_now` en `archive_view.rs`, usadas al navegar en `folder_view.rs` y al extraer en `status_center.rs`):

1. Se busca **una** contraseña asignada por ruta:
   - una ruta `file` igual a la del archivo gana a cualquier carpeta;
   - si no, la ruta `folder` más profunda que contenga el archivo (las subcarpetas cuentan);
   - comparación de rutas como Windows: sin distinguir mayúsculas, separadores normalizados;
   - archivo dentro de otro archivo (issue 2973): se busca por la ruta del archivo exterior en disco.
2. Si la hay, se pone como contraseña de sesión (`set_password`) y se comprueba una sola vez (`check_password`).
   - Si funciona, se abre sin preguntar.
   - Si falla, se olvida y aparece el cuadro con el aviso "La contraseña asignada a esta ruta no funcionó". No se
     prueba nada más.
3. Si no hay contraseña asignada, aparece el cuadro de siempre.

La contraseña tomada de la bóveda sigue la regla de retención de sesión de siempre (`archive_remember_passwords`).

### Cuadro de contraseña

`ask_password` (`archive_view.rs`) muestra, solo si la bóveda está encendida:

```
Contraseña — fotos.7z
Este archivo está protegido con contraseña.

Contraseñas guardadas: [ Elegir…            ▾ ]   ← etiquetas, nunca la contraseña
Contraseña:            [ ••••••••••          ]
[ ] Guardar en la bóveda
    Asignar a: (•) ninguna  ( ) este archivo  ( ) esta carpeta
                                   [ Aceptar ] [ Cancelar ]
```

- Elegir una entrada rellena el campo oculto. El usuario puede seguir editándolo.
- Si la contraseña elegida o escrita ya está en la bóveda, "Guardar" no crea un duplicado: solo añade la ruta a esa
  entrada.
- "Asignar a" solo se activa con "Guardar" marcado. "Esta carpeta" es la carpeta que contiene el archivo.
- Una entrada nueva toma como etiqueta el nombre del archivo (por ejemplo `fotos.7z`). Se puede renombrar en el
  administrador (decisión mía: no pedir un campo más en el cuadro).
- **Solo se guarda si la contraseña abre el archivo.** Lo pedido queda pendiente y se confirma cuando la comprobación
  siguiente pasa. Si falla, se descarta y el cuadro vuelve con "Contraseña incorrecta". Al navegar, esa comprobación
  ya existe (`password_gate`). Al extraer (`status_center.rs`) no existe, porque `needs_password_now` solo mira si hay
  contraseña, así que ahí se hace un `check_password` en segundo plano antes de confirmar el guardado (decisión mía).
- Con la bóveda vacía no se muestra el desplegable, pero sí la casilla "Guardar".
- Hay dos sitios que llaman a `ask_password` (`workspace.rs` y `status_center.rs`), y ambos reciben el cuadro nuevo.

### Administrador (Ajustes)

- Lista: etiqueta · número de rutas · botones Editar y Borrar. Botón "Añadir".
- Editar: etiqueta, contraseña (oculta, con botón "Mostrar") y lista de rutas (añadir archivo, añadir carpeta, quitar).
- "Borrar todas", con confirmación.
- Todas las lecturas, escrituras y llamadas a DPAPI van en el ejecutor de fondo.

## Restricciones del repo (AGENTS.md)

- Sin `cargo fmt`, sin dependencias nuevas y sin tocar `Cargo.lock`, `vendor/` ni `.github/workflows/`.
- Textos de la interfaz en `t!("...")` en turco, con el inglés en `i18n_en.rs`. Quien construye no sabe turco: pone el
  inglés en ambos sitios y lo avisa. No se tocan `locales/*.json`.
- Los comentarios explican el porqué.
- Debe compilar en ARM64: DPAPI existe allí, y nada de esto es exclusivo de x86.
- Nunca se registra en logs una contraseña ni el contenido descifrado.

## Pruebas

- Búsqueda por ruta (pura): archivo gana a carpeta, la carpeta más profunda gana, mayúsculas y separadores, archivo
  anidado, sin coincidencia.
- Ida y vuelta de DPAPI y del JSON en una carpeta temporal.
- Archivo dañado: se lee como vacío y no se sobrescribe.
- Guardado pendiente: se confirma solo tras una comprobación correcta y se descarta tras una incorrecta.
- Sin duplicados: guardar una contraseña existente añade la ruta a esa entrada.
- Prueba manual con `RUSTYFILES_CONFIG_DIR=<carpeta vacía>` y `RUSTYFILES_MULTI_INSTANCE=1`, con zip y 7z cifrados
  (`crates/rf-archive/examples/locked_zip.rs`): abrir, asignar ruta, reiniciar, comprobar que abre solo; cambiar la
  contraseña asignada por una mala y comprobar que pregunta.

## Queda a criterio de quien construye

- Cómo se hace la variante del diálogo: ampliar `prompt::show_inner` o usar `prompt::show_form` con un cuerpo propio.
- Nombres exactos de módulos y funciones.
- Si el estado del guardado pendiente vive en `archive_view.rs` o en el módulo de la bóveda.
