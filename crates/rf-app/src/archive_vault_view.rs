//! Settings' form for one saved archive password: its name, the password (hidden, with the eye that shows it) and the paths it is
//! used for by itself. Shown as a dialog (`prompt::show_form`) from the vault's list in Settings › Files › Archives.

use std::cell::RefCell;
use std::rc::Rc;

use gpui_kit::component::input::InputState;
use gpui_kit::component::{h_flex, v_flex};
use gpui_kit::*;

use crate::archive_vault::{Route, RouteKind};
use crate::prompt::{Body, Button, Kind, MakeBody, text_box};
use crate::t;
use crate::theme::Palette;

struct Form {
    label: Entity<InputState>,
    password: Entity<InputState>,
    routes: Rc<RefCell<Vec<Route>>>,
}

/// Asks Windows' own dialog for a file or a folder (on its STA thread) and adds it to `routes`, then redraws the form.
fn add_route(kind: RouteKind, routes: Rc<RefCell<Vec<Route>>>, form: WeakEntity<Form>, cx: &mut App) {
    let (tx, rx) = futures::channel::oneshot::channel::<Option<std::path::PathBuf>>();
    let title = match kind {
        RouteKind::File => t!("Choose an archive"),
        RouteKind::Folder => t!("Choose a folder"),
    }
    .to_string();
    rf_win::sta::run(move |owner| {
        let pick = match kind {
            RouteKind::File => rf_win::dialogs::Pick::File { filters: &[] },
            RouteKind::Folder => rf_win::dialogs::Pick::Folder,
        };
        let _ = tx.send(rf_win::dialogs::pick(owner, &title, pick));
    });
    cx.spawn(async move |cx| {
        let Ok(Some(path)) = rx.await else { return };
        let r = Route { path, kind };
        if !routes.borrow().contains(&r) {
            routes.borrow_mut().push(r);
        }
        cx.update(|cx| {
            let _ = form.update(cx, |_, cx| cx.notify());
        });
    })
    .detach();
}

impl Render for Form {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let me = cx.weak_entity();
        let mut list = v_flex().gap_1();
        for (i, r) in self.routes.borrow().iter().enumerate() {
            let kind = match r.kind {
                RouteKind::File => t!("This file"),
                RouteKind::Folder => t!("This folder"),
            };
            let (routes, me) = (self.routes.clone(), me.clone());
            list = list.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().text_sm().truncate().child(format!("{kind} — {}", r.path.display())))
                    .child(div().id(("vault-route-x", i)).px_2().cursor_pointer().text_color(p.text_secondary).child("×").on_click(move |_, _, cx| {
                        routes.borrow_mut().remove(i);
                        let _ = me.update(cx, |_, cx| cx.notify());
                    })),
            );
        }
        let (rf, mf) = (self.routes.clone(), me.clone());
        let (rd, md) = (self.routes.clone(), me);
        v_flex()
            .gap_3()
            .child(text_box(&self.label, false, None, p.border, &p))
            .child(text_box(&self.password, true, None, p.border, &p))
            .child(div().text_sm().text_color(p.text_secondary).child(t!("Assigned paths")))
            .child(list)
            .child(
                h_flex()
                    .gap_2()
                    .child(crate::settings_view::button("vault-add-file", &p, t!("Add file…"), move |_, cx| add_route(RouteKind::File, rf.clone(), mf.clone(), cx)))
                    .child(crate::settings_view::button("vault-add-folder", &p, t!("Add folder…"), move |_, cx| add_route(RouteKind::Folder, rd.clone(), md.clone(), cx))),
            )
    }
}

/// Opens the form for the saved password `id`, or for a new one (`None`). Save writes it to the vault (the file is written in the
/// background).
pub(crate) fn edit_entry(id: Option<u64>, window: &mut Window, cx: &mut App) {
    let current = id.and_then(|id| crate::archive_vault::snapshot()?.get(id).cloned());
    let (label0, pw0, routes0) = current.map(|e| (e.label.clone(), e.password.clone(), e.routes.clone())).unwrap_or_default();
    let routes = Rc::new(RefCell::new(routes0));
    let fields: Rc<RefCell<Option<(Entity<InputState>, Entity<InputState>)>>> = Rc::default();
    let (made, form_routes) = (fields.clone(), routes.clone());
    let body: MakeBody = Box::new(move |_submit, window, cx| {
        let label = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(t!("Ad"));
            s.set_value(label0, window, cx);
            s
        });
        let password = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(t!("Parola")).masked(true);
            s.set_value(pw0, window, cx);
            s
        });
        let handle = label.read(cx).focus_handle(cx);
        window.focus(&handle, cx);
        *made.borrow_mut() = Some((label.clone(), password.clone()));
        let view = cx.new(|_| Form { label: label.clone(), password: password.clone(), routes: form_routes });
        let (kl, kp) = (label.clone(), password.clone());
        Body {
            view: view.into(),
            has_keys: Rc::new(move |window: &Window, cx: &App| kl.read(cx).focus_handle(cx).is_focused(window) || kp.read(cx).focus_handle(cx).is_focused(window)),
            enter: Rc::new(move |first: bool, window: &mut Window, cx: &mut App| {
                let handle = if first { label.read(cx).focus_handle(cx) } else { password.read(cx).focus_handle(cx) };
                window.focus(&handle, cx);
            }),
        }
    });
    let save = Button::new(t!("Kaydet"), Kind::Primary, move |_, _, cx| {
        let Some((label, password)) = fields.borrow().clone() else { return Ok(()) };
        let pw = password.read(cx).value().to_string();
        if pw.is_empty() {
            return Err(t!("Parola boş olamaz").to_string());
        }
        let mut name = label.read(cx).value().trim().to_string();
        if name.is_empty() {
            name = t!("Saved password").to_string();
        }
        let list = routes.borrow().clone();
        crate::archive_vault::change(|v| match id {
            Some(id) => v.update(id, name, pw, list),
            None => {
                v.remember(&pw, &name, None);
                for r in list {
                    v.remember(&pw, &name, Some(r));
                }
            }
        });
        cx.refresh_windows();
        Ok(())
    });
    let title = if id.is_some() { t!("Edit saved password") } else { t!("New saved password") };
    crate::prompt::show_form(title, None, body, vec![save, Button::cancel()], window, cx);
}
