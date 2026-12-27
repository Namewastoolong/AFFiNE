//! Interactive hit targets for embedded `audio/*` attachment blocks in Page mode and
//! Edgeless Active Notes: Play/Pause, playback rate dropdown trigger, waveform scrub track,
//! and conditional Reload button on probe/blob failure.

use ui::{
    AnyElement, ClickEvent, Context, MouseButton, MouseDownEvent, SharedString, Window, prelude::*,
    px,
};

use crate::{
    block_flow::{AttachmentAudioControls, FlowBlock, FlowRect, PAGE_SURFACE_ID, PageViewport},
    overlays::transform::{OverlayScreenTransform, viewport_contains, viewport_intersects},
    theme::Palette,
};

use super::*;

/// Coordinate space shared by Page mode and Edgeless Active Note audio overlays and scrub math.
#[derive(Clone, Copy)]
pub enum AudioHitSpace {
    Page {
        viewport: PageViewport,
        vp_origin: (f32, f32),
        pane_origin: (f32, f32),
        scene_transform: Option<OverlayScreenTransform>,
    },
    ActiveNote {
        transform: OverlayScreenTransform,
        vp_origin: (f32, f32),
        vp_size: (f32, f32),
    },
}

fn expand_touch(r: FlowRect) -> FlowRect {
    let pad_x = ((44.0 - r.w).max(0.0) * 0.5).ceil();
    let pad_y = ((44.0 - r.h).max(0.0) * 0.5).ceil();
    FlowRect::new(
        r.x - pad_x,
        r.y - pad_y,
        r.w + 2.0 * pad_x,
        r.h + 2.0 * pad_y,
    )
}

impl AudioHitSpace {
    pub fn to_local(self, world: FlowRect) -> FlowRect {
        match self {
            Self::Page { viewport, .. } => viewport.to_local(&world),
            Self::ActiveNote {
                transform,
                vp_origin,
                ..
            } => transform.rect_to_viewport(vp_origin, &world),
        }
    }

    pub fn window_to_local(self, win_x: f32, win_y: f32) -> (f32, f32) {
        let vp_origin = match self {
            Self::Page { vp_origin, .. } | Self::ActiveNote { vp_origin, .. } => vp_origin,
        };
        (win_x - vp_origin.0, win_y - vp_origin.1)
    }

    /// Map a window-space pointer position to flow-layout world X without double-subtracting
    /// `pane_origin` in Active Notes (whose `transform.origin` is already in window coordinates).
    pub fn window_to_flow_x(self, win_x: f32, win_y: f32) -> f32 {
        match self {
            Self::Page {
                viewport,
                pane_origin,
                scene_transform,
                ..
            } => match scene_transform {
                Some(t) => {
                    t.screen_to_local(win_x - pane_origin.0, win_y - pane_origin.1)
                        .0
                }
                None => win_x - pane_origin.0 - viewport.column_x,
            },
            Self::ActiveNote { transform, .. } => transform.screen_to_local(win_x, win_y).0,
        }
    }

    fn intersects_local(self, local: &FlowRect) -> bool {
        match self {
            Self::Page { viewport, .. } => local.bottom() > 0.0 && local.y < viewport.height,
            Self::ActiveNote { vp_size, .. } => viewport_intersects(local, vp_size.0, vp_size.1),
        }
    }

    fn fully_visible_local(self, local: &FlowRect) -> bool {
        match self {
            Self::Page { viewport, .. } => local.y >= 0.0 && local.bottom() <= viewport.height,
            Self::ActiveNote { vp_size, .. } => viewport_contains(local, vp_size.0, vp_size.1),
        }
    }

    fn scale(self) -> f32 {
        match self {
            Self::Page { .. } => 1.0,
            Self::ActiveNote { transform, .. } => transform.scale,
        }
    }

    fn id_prefix(self) -> &'static str {
        match self {
            Self::Page { .. } => "audio",
            Self::ActiveNote { .. } => "an-audio",
        }
    }
}

impl Overlays {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_audio_controls<V: OverlayHost>(
        &self,
        block: &FlowBlock,
        rect: FlowRect,
        audio: &AttachmentAudioControls,
        scene: &OverlayScene<'_>,
        viewport: PageViewport,
        palette: &Palette,
        window: &Window,
        cx: &mut Context<V>,
        elements: &mut Vec<AnyElement>,
    ) {
        let is_touch = scene.is_touch || scene.form_factor.is_touch_form_factor();
        let ui_state = scene
            .audio_ui
            .as_ref()
            .and_then(|map| map.get(&block.block_id));
        let pane_origin = (
            f32::from(scene.pane_origin.x),
            f32::from(scene.pane_origin.y),
        );
        self.push_audio_controls_in_space(
            block,
            rect,
            audio,
            ui_state,
            is_touch,
            AudioHitSpace::Page {
                viewport,
                vp_origin: (pane_origin.0, pane_origin.1 + scene.topbar_height),
                pane_origin,
                scene_transform: scene.screen_transform,
            },
            palette,
            window,
            cx,
            elements,
        );
    }

    /// Push interactive audio player hit targets for an embedded `audio/*` block inside an
    /// Edgeless Active Note, sharing viewport culling and seek math with Page mode.
    #[allow(clippy::too_many_arguments)]
    pub fn push_active_note_audio_controls<V: OverlayHost>(
        &self,
        block: &FlowBlock,
        rect: FlowRect,
        audio: &AttachmentAudioControls,
        ui_state: Option<&AudioOverlayUiState>,
        transform: OverlayScreenTransform,
        vp_origin: (f32, f32),
        vp_size: (f32, f32),
        palette: &Palette,
        window: &Window,
        cx: &mut Context<V>,
        elements: &mut Vec<AnyElement>,
    ) {
        self.push_audio_controls_in_space(
            block,
            rect,
            audio,
            ui_state,
            false,
            AudioHitSpace::ActiveNote {
                transform,
                vp_origin,
                vp_size,
            },
            palette,
            window,
            cx,
            elements,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_audio_controls_in_space<V: OverlayHost>(
        &self,
        block: &FlowBlock,
        rect: FlowRect,
        audio: &AttachmentAudioControls,
        ui_state: Option<&AudioOverlayUiState>,
        is_touch: bool,
        space: AudioHitSpace,
        palette: &Palette,
        window: &Window,
        cx: &mut Context<V>,
        elements: &mut Vec<AnyElement>,
    ) {
        let audio_ready = ui_state.is_some_and(|u| u.is_ready);
        let reload_error = ui_state.and_then(|u| u.reload_error.as_deref());
        let rate = ui_state.map_or(1.0, |u| u.rate);
        let prefix = space.id_prefix();
        let hover = palette
            .theme
            .css_var("--affine-v2-layer-background-hoverOverlay")
            .unwrap_or(palette.hover);
        let map_hit = |r: FlowRect| {
            let local = space.to_local(r.translated(rect.x, rect.y));
            if is_touch { expand_touch(local) } else { local }
        };

        // 1. Play / Pause circular button.
        let play_local = map_hit(audio.play_btn);
        if space.intersects_local(&play_local) {
            let ev = OverlayEvent::Audio {
                block_id: block.block_id.clone(),
                action: AudioOverlayAction::TogglePlay,
            };
            let mut el = place(play_local)
                .id(SharedString::from(format!(
                    "{prefix}-play-{}",
                    block.block_id
                )))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(emit(cx, move |_: &ClickEvent| ev.clone()));
            if space.fully_visible_local(&play_local) {
                el = el.snapshot(
                    ui::snap_id!("{}.audio_play", block.snapshot_id()),
                    Some(ui::snap_id!("{PAGE_SURFACE_ID}")),
                );
            }
            elements.push(el.into_any_element());
        }

        // 2. Playback rate dropdown trigger (`{rate}x`).
        let rate_local = map_hit(audio.rate_btn(rate));
        if space.intersects_local(&rate_local) {
            let ev = OverlayEvent::ToggleBlockSubmenu(BlockToolbarSubmenu::AudioRate(
                block.block_id.clone(),
            ));
            let mut el = place(rate_local)
                .id(SharedString::from(format!(
                    "{prefix}-rate-{}",
                    block.block_id
                )))
                .cursor_pointer()
                .rounded(px((8.0 * space.scale()).max(2.0)))
                .hover(move |s| s.bg(hover))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_click(emit(cx, move |_: &ClickEvent| ev.clone()));
            if space.fully_visible_local(&rate_local) {
                el = el.snapshot(
                    ui::snap_id!("{}.audio_rate", block.snapshot_id()),
                    Some(ui::snap_id!("{PAGE_SURFACE_ID}")),
                );
            }
            elements.push(el.into_any_element());
        }

        // 3. Waveform scrub track. Mount only when Ready so non-ready cards skip scrub.
        if audio_ready {
            let wf_local = map_hit(audio.waveform_rect);
            if space.intersects_local(&wf_local) {
                let bid = block.block_id.clone();
                let controls = *audio;
                let block_x = rect.x;
                let mut el = place(wf_local)
                    .id(SharedString::from(format!(
                        "{prefix}-waveform-{}",
                        block.block_id
                    )))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |view, ev: &MouseDownEvent, w, cx| {
                            cx.stop_propagation();
                            let win_x = f32::from(ev.position.x);
                            let win_y = f32::from(ev.position.y);
                            let world_x = space.window_to_flow_x(win_x, win_y);
                            let progress = controls.progress_from_local_x(world_x - block_x);
                            view.dispatch_overlay(
                                OverlayEvent::Audio {
                                    block_id: bid.clone(),
                                    action: AudioOverlayAction::SeekStart(progress as f32),
                                },
                                w,
                                cx,
                            );
                        }),
                    );
                if space.fully_visible_local(&wf_local) {
                    el = el.snapshot(
                        ui::snap_id!("{}.audio_waveform", block.snapshot_id()),
                        Some(ui::snap_id!("{PAGE_SURFACE_ID}")),
                    );
                }
                elements.push(el.into_any_element());
            }
        }

        // 4. Reload button (mounted only when failed and a real retry channel exists).
        if let Some(error) = reload_error {
            let reload_local = map_hit(audio.reload_btn(error, window));
            if space.intersects_local(&reload_local) {
                let ev = OverlayEvent::Audio {
                    block_id: block.block_id.clone(),
                    action: AudioOverlayAction::Reload,
                };
                let mut el = place(reload_local)
                    .id(SharedString::from(format!(
                        "{prefix}-reload-{}",
                        block.block_id
                    )))
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(emit(cx, move |_: &ClickEvent| ev.clone()));
                if space.fully_visible_local(&reload_local) {
                    el = el.snapshot(
                        ui::snap_id!("{}.audio_reload", block.snapshot_id()),
                        Some(ui::snap_id!("{PAGE_SURFACE_ID}")),
                    );
                }
                elements.push(el.into_any_element());
            }
        }
    }
}
