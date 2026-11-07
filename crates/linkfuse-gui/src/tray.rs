//! The LinkFuse icon next to the clock: shows whether LinkFuse runs, brings the window back, and
//! has the only Quit (the window's X just hides it).

use eframe::egui;
use std::sync::mpsc::{Receiver, Sender, channel};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

const ICON_SIZE: u32 = 32;
/// Windows shows at most 127 characters of a tray tooltip.
const MAX_TOOLTIP_CHARS: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

/// What the icon shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Running,
    Busy,
    Stopped,
}

pub struct Tray {
    icon: TrayIcon,
    actions: Receiver<TrayAction>,
    shown: Option<(TrayState, String)>,
}

impl Tray {
    /// Create the icon. Must run on the window's (main) thread. `ctx` is woken on every click so
    /// the app sees it even while the window is hidden.
    pub fn new(ctx: &egui::Context) -> anyhow::Result<Self> {
        let show = MenuItem::new("Show LinkFuse", true, None);
        let quit = MenuItem::new("Quit LinkFuse", true, None);
        let menu = Menu::new();
        menu.append(&show)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&quit)?;
        let (show_id, quit_id) = (show.id().clone(), quit.id().clone());

        let (tx, actions) = channel::<TrayAction>();
        let send = move |tx: &Sender<TrayAction>, ctx: &egui::Context, a: TrayAction| {
            let _ = tx.send(a);
            ctx.request_repaint();
        };
        {
            let (tx, ctx) = (tx.clone(), ctx.clone());
            MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
                if e.id == show_id {
                    send(&tx, &ctx, TrayAction::Show);
                } else if e.id == quit_id {
                    send(&tx, &ctx, TrayAction::Quit);
                }
            }));
        }
        {
            let ctx = ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                // A left click on the icon opens the window (the menu is on the right button).
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                    send(&tx, &ctx, TrayAction::Show);
                }
            }));
        }

        let icon = TrayIconBuilder::new()
            .with_icon(icon(TrayState::Stopped)?)
            .with_tooltip("LinkFuse")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()?;
        Ok(Self { icon, actions, shown: None })
    }

    /// Clicks and menu choices since the last call.
    pub fn actions(&self) -> Vec<TrayAction> {
        self.actions.try_iter().collect()
    }

    /// Update the icon and tooltip (only when they changed).
    pub fn show_state(&mut self, state: TrayState, tooltip: &str) {
        let tooltip: String = tooltip.chars().take(MAX_TOOLTIP_CHARS).collect();
        if self.shown.as_ref().is_some_and(|(s, t)| *s == state && *t == tooltip) {
            return;
        }
        if self.shown.as_ref().is_none_or(|(s, _)| *s != state)
            && let Ok(i) = icon(state)
        {
            let _ = self.icon.set_icon(Some(i));
        }
        let _ = self.icon.set_tooltip(Some(&tooltip));
        self.shown = Some((state, tooltip));
    }
}

fn icon(state: TrayState) -> anyhow::Result<Icon> {
    Ok(Icon::from_rgba(icon_rgba(state), ICON_SIZE, ICON_SIZE)?)
}

/// A filled circle in the state's colour with two white links joined by a bar (drawn here, so no
/// image file is needed). Edges are anti-aliased.
fn icon_rgba(state: TrayState) -> Vec<u8> {
    let (r, g, b) = match state {
        TrayState::Running => (40, 160, 80),
        TrayState::Busy => (225, 140, 40),
        TrayState::Stopped => (130, 130, 130),
    };
    let n = ICON_SIZE as f32;
    let c = n / 2.0;
    let mut out = Vec::with_capacity((ICON_SIZE * ICON_SIZE * 4) as usize);
    for y in 0..ICON_SIZE {
        for x in 0..ICON_SIZE {
            let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
            let d = ((px - c).powi(2) + (py - c).powi(2)).sqrt();
            let alpha = (c - 0.5 - d + 0.5).clamp(0.0, 1.0); // circle radius c - 0.5
            // White marks: two dots and the bar between them.
            let dot = |cx: f32| ((px - cx).powi(2) + (py - c).powi(2)).sqrt() <= n * 0.14;
            let bar = (py - c).abs() <= n * 0.06 && px >= n * 0.3 && px <= n * 0.7;
            let white = dot(n * 0.3) || dot(n * 0.7) || bar;
            let (pr, pg, pb) = if white { (255, 255, 255) } else { (r, g, b) };
            out.extend_from_slice(&[pr, pg, pb, (alpha * 255.0).round() as u8]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_is_a_round_coloured_badge() {
        for state in [TrayState::Running, TrayState::Busy, TrayState::Stopped] {
            let px = icon_rgba(state);
            assert_eq!(px.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
            assert_eq!(px[3], 0, "corner is transparent");
            let mid = ((ICON_SIZE / 2 * ICON_SIZE + ICON_SIZE / 2) * 4) as usize;
            assert_eq!(&px[mid..mid + 4], &[255, 255, 255, 255], "centre bar is white");
            let edge = ((ICON_SIZE / 2 * ICON_SIZE + 2) * 4) as usize;
            assert_eq!(px[edge + 3], 255, "inside the circle is opaque");
        }
        assert_ne!(icon_rgba(TrayState::Running), icon_rgba(TrayState::Stopped));
    }
}
