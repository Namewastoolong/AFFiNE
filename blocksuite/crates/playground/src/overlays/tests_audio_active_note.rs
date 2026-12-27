//! Active Note audio waveform non-zero `pane_origin` regression test.

use std::sync::Arc;

use blocksuite_editor::block_flow::AudioPlaybackHost;
use ui::{
    AppContext as _, Application, Bounds, HeadlessPlatform, WindowBounds, WindowOptions, point, px,
    size,
};

use crate::{
    FormFactor, HOME_PAGE_ID, PlaygroundMode, PlaygroundOptions, PlaygroundTheme, PlaygroundView,
    block_flow::{AudioMetadata, AudioProbeResult},
    overlays::{
        MockAudioPlaybackHost,
        tests_audio_block::{AudioHostGuard, audio_doc},
    },
};

#[test]
fn active_note_waveform_first_click_respects_nonzero_pane_origin() {
    struct OffsetHost {
        pane_origin: (f32, f32),
        pane_size: (f32, f32),
        editor: ui::Entity<PlaygroundView>,
    }
    impl ui::Render for OffsetHost {
        fn render(
            &mut self,
            _: &mut ui::Window,
            _: &mut ui::Context<Self>,
        ) -> impl ui::IntoElement {
            use ui::{ParentElement, Styled, div};
            div().relative().size_full().child(
                div()
                    .absolute()
                    .left(px(self.pane_origin.0))
                    .top(px(self.pane_origin.1))
                    .w(px(self.pane_size.0))
                    .h(px(self.pane_size.1))
                    .child(self.editor.clone()),
            )
        }
    }

    let mock = MockAudioPlaybackHost::new();
    mock.set_probe(
        "blob-audio-1",
        AudioProbeResult::Ready(AudioMetadata {
            duration_secs: 42.0,
            waveform: Arc::from(vec![0.5; 1000]),
        }),
    );
    let _guard = AudioHostGuard::with(mock.clone());
    let mut doc = audio_doc(true, false);
    doc.workspace
        .ensure_page(HOME_PAGE_ID)
        .expect("page")
        .set_block_xywh("p-note", [0.0, 0.0, 520.0, 160.0], 20)
        .expect("xywh");
    let platform = HeadlessPlatform::new(1280, 800, 1.0);
    let app = Application::with_platform(platform.clone()).run_embedded(|cx| {
        crate::register_bundled_fonts(cx).unwrap();
    });
    let pane_origin = (160.0_f32, 40.0_f32);
    let pane_size = (960.0_f32, 720.0_f32);
    let editor_slot: std::rc::Rc<std::cell::RefCell<Option<ui::Entity<PlaygroundView>>>> =
        std::rc::Rc::new(std::cell::RefCell::new(None));
    let slot_clone = editor_slot.clone();
    let win = app
        .update(|cx| {
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        point(px(0.0), px(0.0)),
                        size(px(1280.0), px(800.0)),
                    ))),
                    ..Default::default()
                },
                |_, cx| {
                    let editor = cx.new(|cx| {
                        PlaygroundView::with_options(
                            PlaygroundOptions {
                                theme: PlaygroundTheme::Light,
                                form_factor: FormFactor::Desktop,
                                hide_chrome: true,
                                ..Default::default()
                            },
                            cx,
                        )
                    });
                    *slot_clone.borrow_mut() = Some(editor.clone());
                    cx.new(|_| OffsetHost {
                        pane_origin,
                        pane_size,
                        editor,
                    })
                },
            )
        })
        .unwrap();
    let headless = platform.windows().into_iter().next().unwrap();
    let editor = editor_slot.borrow().clone().unwrap();
    let draw = || {
        headless.request_frame();
        platform.run_until_parked();
        app.update(|cx| {
            let _ = win.update(cx, |_, w, _| w.render_to_image());
        });
        platform.run_until_parked();
    };
    app.update(|cx| {
        editor.update(cx, |v, cx| {
            v.set_document(doc, cx);
            v.set_mode_immediate(PlaygroundMode::Edgeless, cx);
        });
    });
    draw();
    app.update(|cx| {
        editor.update(cx, |v, cx| {
            v.edgeless.authoring.inline_edit =
                Some(crate::edgeless::EdgelessInlineEdit::SpatialBlock {
                    block_id: "p-note".into(),
                    is_note: true,
                    created_new: false,
                });
            cx.notify();
        });
    });
    draw();
    let (mid_x, mid_y) = app.update(|cx| {
        let v = editor.read(cx);
        assert!(
            (f32::from(v.pane_origin().x) - pane_origin.0).abs() <= 1.0,
            "expected non-zero pane_origin.x={}, got {:?}",
            pane_origin.0,
            v.pane_origin()
        );
        let (_, layout, Some(t)) = v.active_overlay_target().expect("target") else {
            panic!("missing active note transform");
        };
        let blk = layout.block("b-audio").expect("audio block");
        let c = blk.body.audio_controls().expect("audio controls");
        let s = t.rect_to_screen(&c.waveform_rect.translated(blk.x, blk.y));
        (s.x + s.w * 0.5, s.y + s.h * 0.5)
    });
    headless.dispatch_input(ui::PlatformInput::MouseDown(ui::MouseDownEvent {
        position: point(px(mid_x), px(mid_y)),
        button: ui::MouseButton::Left,
        click_count: 1,
        modifiers: ui::Modifiers::default(),
        first_mouse: false,
    }));
    draw();
    let key = app.update(|cx| editor.read(cx).audio.active_key("b-audio").unwrap());
    let pos = mock.playback_snapshot(&key).position_secs;
    assert!(
        (18.0..=24.0).contains(&pos),
        "ActiveNote first click on waveform midpoint with pane_origin.x=160 must seek ~0.5 (21s), got {pos}"
    );
}
