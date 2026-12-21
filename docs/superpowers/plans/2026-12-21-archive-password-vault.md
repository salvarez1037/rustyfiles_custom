# Bóveda de contraseñas de archivos — plan de implementación

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Guardar contraseñas de archivos comprimidos en una bóveda cifrada con DPAPI, usar sola solo la asignada a una
ruta y elegir a mano entre las guardadas en el cuadro de contraseña.

**Architecture:** `rf-win` gana un envoltorio DPAPI (`secret.rs`). `rf-app` gana `archive_vault.rs`, que contiene el
modelo, la búsqueda por ruta, el archivo cifrado y el estado global. `archive_view.rs` lo consulta en `password_gate` y
`needs_password_now`, y su `ask_password` usa una variante de `prompt` con un selector que rellena el campo oculto.
Ajustes tiene el interruptor y el administrador.

**Tech Stack:** Rust, GPUI (`gpui_kit`), crate `windows` (`Win32_Security_Cryptography`, ya activada en el
`Cargo.toml` raíz), serde_json.

**Spec:** `docs/superpowers/specs/2026-12-21-archive-password-vault-design.md`

## Global Constraints

- Sin dependencias nuevas, sin tocar `Cargo.lock`, `vendor/` ni `.github/workflows/`. Nunca `cargo fmt`, y no
  reformatear líneas ajenas.
- Ajuste nuevo `archive_password_vault`, **apagado por defecto**.
- Textos de la interfaz en `t!("...")`. Como no hay traductor de turco, se pone **el inglés como clave y como
  traducción** en `crates/rf-app/src/i18n_en.rs`, y se avisa en el PR. No se tocan `locales/*.json`.
- Nada de disco ni de DPAPI en el hilo de la interfaz (`cx.background_spawn` o hilo propio).
- Nunca escribir una contraseña en logs, mensajes de error ni `Debug`: `Entry` implementa `Debug` a mano, sin el
  campo `password`.
- Archivo: `rf_settings::app_dir()/archive-passwords.bin`, JSON `{ "version": 1, "entries": [...] }` cifrado entero
  con `CryptProtectData` (`CRYPTPROTECT_UI_FORBIDDEN`). Escritura atómica (`.tmp` + `rename`).
- Debe compilar en ARM64 y en Linux. DPAPI solo existe en Windows: fuera de Windows la bóveda queda siempre apagada y
  su tarjeta no aparece.
- Comentarios que explican el porqué. Commits con títulos en inglés claro, de menos de 72 caracteres.
- Probar a mano solo con `RUSTYFILES_CONFIG_DIR=<carpeta vacía>` y `RUSTYFILES_MULTI_INSTANCE=1`.

## Review Focus

1. **Rutas con otra forma** (`c:/Users/X/a.zip` frente a `C:\Users\x\A.ZIP`, rutas UNC `\\srv\share\a.7z`, barra
   final en la carpeta): tienen que coincidir. Prueba en la tarea 2.
2. **Una carpeta asignada no debe atrapar a su hermana por prefijo de texto** (`C:\fotos` no contiene
   `C:\fotos2\a.zip`). Prueba en la tarea 2.
3. **Contraseñas y etiquetas Unicode largas** (emoji, acentos, 500 caracteres): deben volver idénticas tras cifrar y
   guardar. Prueba en la tarea 2.
4. **La contraseña asignada está mal:** se prueba una sola vez, sale el cuadro con su aviso y no se vuelve a probar sola
   hasta que la bóveda cambie. Prueba en la tarea 3.
5. **Se apaga la bóveda con el cuadro abierto:** al pulsar Aceptar no se guarda nada. Comprobación en la tarea 5
   (`save_after_check` mira `enabled()`), con prueba en la tarea 2.

---

### Task 1: Envoltorio DPAPI en rf-win

**Files:**
- Create: `crates/rf-win/src/secret.rs`
- Modify: `crates/rf-win/src/lib.rs` (añadir `pub mod secret;`)

**Interfaces:**
- Produces: `rf_win::secret::protect(plain: &[u8]) -> anyhow::Result<Vec<u8>>` y
  `rf_win::secret::unprotect(blob: &[u8]) -> anyhow::Result<Vec<u8>>`. Solo existen en Windows.

- [ ] **Step 1: Pruebas que fallan** en `secret.rs`, dentro de `#[cfg(test)] mod tests`:
  - `a_secret_comes_back_as_it_went`: `unprotect(&protect(b"p\xc3\xa1ss").unwrap()).unwrap() == b"p\xc3\xa1ss"`, y
    el blob no contiene la secuencia `b"p\xc3\xa1ss"`.
  - `a_changed_blob_is_refused`: se invierte un byte del medio del blob y se comprueba `unprotect(..).is_err()`.
- [ ] **Step 2:** `cargo test -p rf-win secret` → FALLA (el módulo no existe).
- [ ] **Step 3: Implementar.** Usar `CryptProtectData` y `CryptUnprotectData` con `CRYPT_INTEGER_BLOB`, sin entropía
  extra y con `CRYPTPROTECT_UI_FORBIDDEN`. Copiar la salida a un `Vec` y liberarla con `LocalFree`. Antes de liberar,
  poner a cero el buffer del texto plano devuelto por `CryptUnprotectData`.
- [ ] **Step 4:** `cargo test -p rf-win secret` → PASA.
- [ ] **Step 5: Commit** `git commit -m "Archive passwords can be encrypted for the Windows user" -- crates/rf-win/src/secret.rs crates/rf-win/src/lib.rs`

### Task 2: La bóveda: modelo, búsqueda por ruta y archivo

**Files:**
- Create: `crates/rf-app/src/archive_vault.rs`
- Modify: `crates/rf-app/src/lib.rs` (añadir `mod archive_vault;` junto a `mod archive_view;`)

**Interfaces:**
- Consumes: `rf_win::secret::{protect, unprotect}` (tarea 1), solo dentro de `#[cfg(windows)]`.
- Produces (todo `pub(crate)`):
  - `#[derive(Clone, Serialize, Deserialize, PartialEq)] struct Vault { version: u32, entries: Vec<Entry> }`.
  - `struct Entry { id: u64, label: String, password: String, routes: Vec<Route> }`, con `Debug` a mano y sin
    contraseña.
  - `struct Route { path: PathBuf, kind: RouteKind }` y `enum RouteKind { File, Folder }`, en serde como
    `"file"`/`"folder"`.
  - `impl Vault`:
    - `fn routed(&self, archive: &Path) -> Option<&Entry>` (pura);
    - `fn remember(&mut self, password: &str, label: &str, route: Option<Route>) -> u64` (devuelve el id; no duplica:
      si la contraseña ya existe, solo añade la ruta, y una ruta igual no se repite);
    - `fn remove(&mut self, id: u64)`;
    - `fn get(&self, id: u64) -> Option<&Entry>`;
    - `fn update(&mut self, id: u64, label: String, password: String, routes: Vec<Route>)`.
  - `enum Loaded { Ok(Vault), Missing, Unreadable }`, `fn load_from(path: &Path) -> Loaded` y
    `fn save_to(path: &Path, v: &Vault) -> anyhow::Result<()>`.
  - Estado global (`static STATE: Mutex<State>`):
    - `fn set_enabled(on: bool)` (al encender, carga en un hilo de fondo; al apagar, vacía la memoria);
    - `fn enabled() -> bool` (siempre `false` fuera de Windows);
    - `fn unreadable() -> bool`;
    - `fn labels() -> Vec<(u64, String)>` (solo memoria; vacío si aún no cargó);
    - `fn password_of(id: u64) -> Option<String>`;
    - `fn routed_password(archive: &Path) -> Option<String>` (carga si hace falta; se llama desde fondo);
    - `fn change(f: impl FnOnce(&mut Vault))` (aplica y guarda en un hilo de fondo; con `unreadable()` no hace nada);
    - `fn save_after_check(archive: PathBuf, password: String, label: String, route: Option<Route>)` (en un hilo de
      fondo: `rf_archive::check_password(&archive, &Options { password: Some(..), ..Default::default() })`; si va bien
      y `enabled()`, llama a `change(remember)`);
    - `fn start_over()` (renombra el archivo ilegible a `.bak` y empieza vacía);
    - `fn clear_all()`;
    - `fn generation() -> u64` (sube con cada `change`; la tarea 3 lo usa).
  - `#[cfg(test)] fn set_for_test(v: Option<Vault>)` (enciende el estado con esa bóveda en memoria, sin disco).

- [ ] **Step 1: Pruebas que fallan** (`#[cfg(test)] mod tests`):
  - `a_file_route_beats_any_folder`: una entrada de carpeta `C:\a` y una de archivo `C:\a\b\x.zip`; `routed` de
    `C:\a\b\x.zip` devuelve la de archivo.
  - `the_deepest_folder_wins`: carpetas `C:\a` y `C:\a\b`; `routed(C:\a\b\c\x.7z)` es la de `C:\a\b`.
  - `paths_match_as_windows_compares_them`: la ruta `c:/Users/X/` como carpeta coincide con `C:\users\x\A.ZIP`;
    `\\srv\share` coincide con `\\SRV\Share\d\a.7z`.
  - `a_folder_does_not_hold_its_namesake`: la carpeta `C:\fotos` no coincide con `C:\fotos2\a.zip`.
  - `no_route_no_password`: `routed` da `None` cuando nada coincide.
  - `remembering_a_known_password_adds_the_route`: dos `remember` con la misma contraseña y rutas distintas dejan 1
    entrada con 2 rutas; repetir la misma ruta la deja en 2.
  - `the_file_round_trips` (`#[cfg(windows)]`): `save_to` y luego `load_from` en una carpeta temporal (patrón
    `std::env::temp_dir().join(format!("rf-vault-{}", std::process::id()))`, como `archive_view.rs`) con contraseña
    `"pä$$ 🔑"` y etiqueta de 500 `'ñ'` devuelve `Loaded::Ok` igual. Los bytes del archivo no contienen `"pä$$"` en
    UTF-8.
  - `a_damaged_file_is_unreadable_and_kept`: escribir `b"basura"` en el archivo; `load_from` da `Unreadable` y el
    archivo sigue con `b"basura"`.
  - `a_missing_file_is_missing`.
  - `nothing_is_saved_once_the_vault_is_off`: `set_for_test(Some(vacía))`, luego `set_enabled(false)`, luego
    `change(|v| { v.remember("x", "l", None); })`; `labels()` queda vacío.
- [ ] **Step 2:** `cargo test -p rf-app archive_vault` → FALLA.
- [ ] **Step 3: Implementar.**
  - Normalización de rutas para comparar: pasar `/` a `\`, quitar `\` finales y comparar sin distinguir mayúsculas
    (`to_lowercase`).
  - Una carpeta contiene un archivo si la ruta normalizada del archivo empieza por `carpeta + "\"`.
  - Ids: el mayor existente + 1.
  - Ruta del archivo: `rf_settings::app_dir()?.join("archive-passwords.bin")`.
  - Fuera de Windows, `protect`/`unprotect` son funciones privadas que devuelven `Err`.
- [ ] **Step 4:** `cargo test -p rf-app archive_vault` → PASA.
- [ ] **Step 5: Commit** `git commit -m "Archive passwords can be kept in an encrypted vault" -- crates/rf-app/src/archive_vault.rs crates/rf-app/src/lib.rs`

### Task 3: Usar sola la contraseña asignada a la ruta

**Files:**
- Modify: `crates/rf-app/src/archive_view.rs` (`password_gate`, `needs_password_now`, `ask_password` solo en el texto
  del aviso, y las pruebas)

**Interfaces:**
- Consumes: `archive_vault::{enabled, routed_password, generation, set_for_test}`.
- Produces: `pub fn routed_failed(archive: &Path) -> bool` (la tarea 5 lo lee para el aviso).
  `static ROUTED_FAILED: Mutex<Option<HashMap<PathBuf, u64>>>` guarda el archivo y la `generation()` del momento en
  que falló. Con la misma generación no se vuelve a probar sola.

- [ ] **Step 1: Pruebas que fallan** (en las pruebas de `archive_view.rs`, con un zip cifrado como en
  `the_password_probe_is_kept_by_the_date_and_dropped_when_the_archive_is_forgotten`, contraseña `"x"`):
  - `the_routed_password_opens_the_archive_by_itself`: `set_for_test` con la entrada `"x"` asignada como archivo a
    ese zip; `password_gate(&zip) == None` y `options(&zip).password == Some("x")`.
  - `a_wrong_routed_password_is_tried_once`: la entrada `"y"` asignada; `password_gate == Some(false)`,
    `routed_failed(&zip)` es verdadero, y una segunda llamada no vuelve a probar (`options(&zip).password` sigue
    `None`, `Some(false)`).
  - `the_routed_password_also_serves_extraction`: con `"x"` asignada, `needs_password_now(&zip) == false`.
  - `nothing_routed_asks_as_before`: con una bóveda vacía, `password_gate == Some(false)`.
  - `a_nested_archive_answers_to_the_outer_archives_route`: la ruta de carpeta del zip exterior cubre
    `exterior.zip\interior.7z` (es la ruta que reciben `needs_password_now` y `options` para el anidado).
  - Cada prueba termina con `set_for_test(None)` y `clear_passwords()`.
- [ ] **Step 2:** `cargo test -p rf-app archive_view` → FALLA.
- [ ] **Step 3: Implementar** `fn try_routed(archive: &Path) -> bool` y llamarla en `password_gate` (cuando
  `opts.password.is_none()`) y en `needs_password_now` (antes de la comprobación final). La función hace esto:
  - si `!archive_vault::enabled()` o ya falló con la generación actual, devuelve `false`;
  - si no, pide `routed_password(archive)`, y si hay una, llama a `set_password` y a `rf_archive::check_password`;
  - si funciona, devuelve `true`; si no, llama a `set_password(None)`, anota el fallo y devuelve `false`.

  En `needs_password_now` se usa el archivo real (`real`), pero se busca la ruta por el `archive` original.
- [ ] **Step 4:** `cargo test -p rf-app archive_view` → PASA (también las pruebas que ya existían).
- [ ] **Step 5: Commit** `git commit -m "An archive opens by itself with the password assigned to its path" -- crates/rf-app/src/archive_view.rs`

### Task 4: El ajuste

**Files:**
- Modify: `crates/rf-settings/src/lib.rs` (campo después de `archive_remember_passwords`, con `false` en el default)
- Modify: `crates/rf-app/src/settings.rs` (junto a la línea 97: `crate::archive_vault::set_enabled(self.archive_password_vault);`)
- Modify: `crates/rf-app/src/settings_reset.rs` (añadir `"archive_password_vault"` en las dos listas donde está
  `"archive_remember_passwords"`)
- Modify: `crates/rf-app/src/settings_view.rs` (tarjeta después de `archive-remember-pw`, `#[cfg(windows)]`)
- Modify: `crates/rf-app/src/i18n_en.rs`

**Interfaces:**
- Produces: `Settings::archive_password_vault: bool`. En la tarjeta: `L::Lock`, título
  `t!("Save archive passwords in an encrypted vault")`, descripción
  `t!("Only the password assigned to a file or folder is used by itself; the others are picked in the password box")`,
  control `sw("archive-pw-vault", p, s.archive_password_vault, |s, v| s.archive_password_vault = v)`.

- [ ] **Step 1: Prueba que falla** en `rf-settings`: `the_archive_vault_starts_off`, que comprueba
  `Settings::default().archive_password_vault == false`. Las pruebas de `settings_reset.rs` que comprueban que cada
  campo esté listado también deben fallar hasta añadirlo.
- [ ] **Step 2:** `cargo test -p rf-settings -p rf-app settings` → FALLA.
- [ ] **Step 3: Implementar** las cinco ediciones de arriba, con los pares en inglés `("...", "...")` en `i18n_en.rs`.
- [ ] **Step 4:** `cargo test -p rf-settings -p rf-app settings` → PASA.
- [ ] **Step 5: Commit** `git commit -m "Settings has a switch for the archive password vault" -- <los cinco archivos>`

### Task 5: El cuadro de contraseña con selector, guardar y asignar

**Files:**
- Modify: `crates/rf-app/src/prompt.rs`
- Modify: `crates/rf-app/src/archive_view.rs` (`ask_password`)
- Modify: `crates/rf-app/src/i18n_en.rs`

**Interfaces:**
- Consumes: `archive_vault::{enabled, labels, password_of, save_after_check, Route, RouteKind}`,
  `archive_view::routed_failed`, y `prompt::{Choice, Check}` (ya existen).
- Produces en `prompt.rs`:
  - `pub struct Fill { pub label: SharedString, pub items: Vec<(SharedString, u64)>, pub value_of: Rc<dyn Fn(u64) -> Option<String>> }`;
  - `pub fn show_secret_with(title, message: Option<String>, placeholder: String, fill: Option<Fill>, choices: Vec<Choice>, checks: Vec<Check>, buttons: Vec<Button>, window, cx)`.

  Se añade un campo `fill: Option<Fill>` a `DialogView` y un parámetro a `show_inner`. Las demás llamadas pasan `None`.
  El selector se dibuja encima del campo con `crate::select_box::select_box` (texto `t!("Saved passwords")`). Elegir
  una opción hace `input.set_value(value_of(id), window, cx)`.

- [ ] **Step 1: Prueba que falla** (pura, en `archive_view.rs`): `the_route_choice_maps_to_a_route`, sobre la función
  nueva `fn route_for(archive: &Path, choice: usize) -> Option<Route>`:
  - `0` → `None`;
  - `1` → `File(archive)`;
  - `2` → `Folder(carpeta del archivo)`;
  - con un anidado `ext.zip\in.7z` → la ruta del `ext.zip` en disco o de su carpeta.
- [ ] **Step 2:** `cargo test -p rf-app archive_view::tests::the_route_choice` → FALLA.
- [ ] **Step 3: Implementar.**
  - `ask_password`: con `archive_vault::enabled()` usa `show_secret_with`.
    - `fill` aparece solo si `labels()` no está vacío.
    - `checks`: `[Check "Save in the vault"]`.
    - `choices`: `[Choice "Assign to" → "None" | "This file" | "This folder"]`.
  - Mensaje: si `routed_failed(&archive)` → `t!("The password assigned to this path did not work.")`; si no, el de
    siempre.
  - En Aceptar, después de `set_password` y antes de `then(cx)`: si la casilla está marcada, llamar a
    `save_after_check(archive, pw, display_name, route_for(..))`. La elección de ruta sin la casilla marcada se ignora.
  - Con la bóveda apagada, el cuadro es exactamente el de hoy (`show_secret`).
- [ ] **Step 4:** `cargo test -p rf-app` → PASA. `cargo build -p rf-app` sin avisos nuevos.
- [ ] **Step 5: Prueba a mano** con `RUSTYFILES_CONFIG_DIR=<vacía>`, `RUSTYFILES_MULTI_INSTANCE=1` y un zip y un 7z
  cifrados (`cargo run -p rf-archive --example locked_zip`, o `compress_with`):
  1. Encender la bóveda y abrir el zip: aparece el cuadro sin selector. Escribir la contraseña, marcar Guardar con
     "Este archivo" y aceptar.
  2. Cerrar y volver a abrir el programa: el zip se abre sin preguntar.
  3. Abrir el 7z: aparece el selector con `locked.zip`. Elegirlo rellena el campo.
  4. Escribir una contraseña mala con Guardar marcado: no se crea entrada.
  5. Extraer el zip desde el menú: no pregunta.

  Guardar una captura del cuadro para el PR fuera del repo (no en `.agent-screenshots/` del árbol).
- [ ] **Step 6: Commit** `git commit -m "The password box can pick a saved password and save a new one" -- crates/rf-app/src/prompt.rs crates/rf-app/src/archive_view.rs crates/rf-app/src/i18n_en.rs`

### Task 6: El administrador en Ajustes

**Files:**
- Create: `crates/rf-app/src/archive_vault_view.rs` (el formulario de una entrada, como `Body` de `prompt::show_form`)
- Modify: `crates/rf-app/src/settings_view.rs`
- Modify: `crates/rf-app/src/lib.rs`
- Modify: `crates/rf-app/src/i18n_en.rs`

**Interfaces:**
- Consumes: `archive_vault::{enabled, unreadable, labels, password_of, change, start_over, clear_all, Vault::{get, update, remove, remember}, Route, RouteKind}`,
  `prompt::{show_form, ask, Body, MakeBody}` y
  `rf_win::dialogs::{pick, Pick::{File, Folder}}` (en `rf_win::sta::run`, como `status_center::extract_pick`).
- Produces: `pub fn edit_entry(id: Option<u64>, window, cx)` (`None` = entrada nueva).

- [ ] **Step 1: Implementar la lista.** Va bajo la tarjeta del interruptor, solo con la bóveda encendida y
  `#[cfg(windows)]`:
  - una fila por entrada: etiqueta, `"{n} paths"`, botones `Edit` y `Delete`;
  - `Delete` pide confirmación con `prompt::ask` y luego `change(|v| v.remove(id))`;
  - debajo, `Add password` y `Delete all`, este último con `prompt::ask` → `clear_all()`;
  - con `unreadable()`: aviso `t!("The vault file could not be read (another user or computer, or damaged). It was left untouched.")`
    y un botón `Start over` → `start_over()`.

  Ajustes se vuelve a dibujar cuando cambia la bóveda: `change` hace `cx.refresh_windows()` mediante un callback que
  registra `settings_view`, o la vista vuelve a leer `generation()` en cada render. Lo decide quien implementa.
- [ ] **Step 2: Implementar el formulario** (`archive_vault_view.rs`):
  - etiqueta (`InputState`);
  - contraseña (`InputState` con `.masked(true)`, que ya trae el ojo para mostrar);
  - lista de rutas con `×` para quitar, y los botones `Add file…` y `Add folder…`;
  - Guardar valida que la contraseña no esté vacía (`Err(t!("Password cannot be empty"))`) y aplica
    `change(update | remember)`.
- [ ] **Step 3:** `cargo test -p rf-app` y `cargo build -p rf-app` → sin errores ni avisos nuevos.
- [ ] **Step 4: Prueba a mano** (mismo entorno aislado):
  1. Añadir una entrada a mano con una ruta de carpeta: los archivos cifrados de esa carpeta se abren solos.
  2. Editar su contraseña a una mala: abre el cuadro con el aviso de contraseña asignada.
  3. Borrar la entrada y luego "Borrar todas" (las dos piden confirmación).
  4. Escribir `basura` en `archive-passwords.bin`: aparece el aviso; "Empezar de nuevo" deja `archive-passwords.bin.bak`.
- [ ] **Step 5: Commit** `git commit -m "Settings lists, edits and deletes the saved archive passwords" -- <los cuatro archivos>`

### Task 7: Verificación final

- [ ] **Step 1:** `cargo test -p rf-app -p rf-win -p rf-core -p rf-settings`. Si falla una prueba, correrla en un
  `main` limpio antes de atribuirla a este cambio.
- [ ] **Step 2:** `cargo build --release -p rf-app -p rf-dialog`.
- [ ] **Step 3:** `cargo build --release -p rf-app --target aarch64-pc-windows-msvc --locked`, si el objetivo está
  instalado. Si no, apuntarlo como no probado.
- [ ] **Step 4:** `git diff main --stat`: solo los archivos de las tareas, sin `Cargo.lock` ni archivos reformateados.
- [ ] **Step 5:** Anotar lo no probado: Windows 10, ARM64 si no se compiló, y Linux (solo compilación, si se hace).
