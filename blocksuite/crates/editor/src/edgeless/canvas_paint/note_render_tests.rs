use std::borrow::Cow;

use blocksuite_playground_doc::{
    read::{BlockContent, BlockNode, NoteDisplayMode, PageSnapshot, RichText},
    schema::ParagraphType,
};
use image::RgbaImage;
use serde_json::json;
use ui::{
    AppContext as _, Application, Bounds, HeadlessPlatform, IntoElement, Render, Window,
    WindowBounds, WindowOptions, point, px, size,
};
use y_octo::{TextDeltaOp, TextInsert};

use super::{build_edgeless_layer_prepared, note_body};
use crate::{
    PlaygroundTheme,
    edgeless::{
        EdgelessCamera, EdgelessCanvasState, EdgelessRenderInput, NOTE_CARD_PADDING,
        prepare_edgeless_scene,
    },
};

const WIDTH: u32 = 360;
const HEIGHT: u32 = 150;

fn block(id: &str, flavour: &str, content: BlockContent, children: Vec<BlockNode>) -> BlockNode {
    BlockNode {
        id: id.into(),
        flavour: flavour.into(),
        version: None,
        content,
        props: Default::default(),
        children,
    }
}

fn snapshot(text: &str, scale: f32, collapsed: bool) -> PageSnapshot {
    let children = (0..80)
        .map(|index| {
            let text = if index == 0 { text } else { "" };
            block(
                &index.to_string(),
                "affine:paragraph",
                BlockContent::Paragraph {
                    kind: if index == 0 {
                        ParagraphType::H1
                    } else {
                        ParagraphType::Text
                    },
                    text: RichText {
                        plain: text.into(),
                        delta: (!text.is_empty())
                            .then(|| TextDeltaOp::Insert {
                                insert: TextInsert::Text(text.into()),
                                format: None,
                            })
                            .into_iter()
                            .collect(),
                    },
                    collapsed: false,
                    text_align: None,
                },
                vec![],
            )
        })
        .collect();
    let mut note = block(
        "note",
        "affine:note",
        BlockContent::Note {
            display_mode: NoteDisplayMode::EdgelessOnly,
            xywh: "[-20,0,400,275]".into(),
            background: json!("#ffffff"),
            hidden: false,
        },
        children,
    );
    note.props = [
        ("prop:index".into(), json!("a0")),
        ("prop:edgeless.scale".into(), json!(scale)),
        ("prop:edgeless.collapse".into(), json!(collapsed)),
        ("prop:edgeless.collapsedHeight".into(), json!(275)),
        ("prop:edgeless.style.shadowType".into(), json!("")),
    ]
    .into();
    PageSnapshot {
        doc_id: "note-ink".into(),
        surface_ref_registration: Default::default(),
        root: Some(block(
            "page",
            "affine:page",
            BlockContent::Page {
                title: RichText::default(),
            },
            vec![note],
        )),
        detached: vec![],
        lookup: Default::default(),
    }
}

struct NoteView {
    snapshot: PageSnapshot,
    pan_from_heading: f32,
    pan_below_inner: Option<f32>,
    verify_overflow: bool,
    capturing: bool,
}

impl Render for NoteView {
    fn render(&mut self, window: &mut Window, cx: &mut ui::Context<Self>) -> impl IntoElement {
        let theme = PlaygroundTheme::Light;
        let input = EdgelessRenderInput {
            snapshot: &self.snapshot,
            doc_rev: 1,
            env_rev: 1,
            preview_rev: 0,
            preedit_nonce: 0,
            theme,
            palette: &theme.palette(),
            page_titles: &Default::default(),
            images: &Default::default(),
            pdf_previews: None,
            doc_directory: None,
            viewport_width: WIDTH as f32,
            viewport_height: HEIGHT as f32,
            direction: ui::Direction::Ltr,
            locale: ui_i18n::Locale::En,
            form_factor: crate::FormFactor::Desktop,
            utc_offset_minutes: 0,
            utc_offset_at: None,
            editing_selection: None,
            local_collapsed: None,
            default_code_line_numbers: None,
            audio_paints: None,
        };
        let mut state = EdgelessCanvasState::new();
        let scene = prepare_edgeless_scene(&mut state, &input, window);
        let note = &scene.notes[0];
        let heading = &note.layout.blocks[0];
        let body_y = note.rect.y + NOTE_CARD_PADDING;
        let pan = self.pan_below_inner.map_or_else(
            || note.rect.y + (NOTE_CARD_PADDING + heading.y) * note.scale + self.pan_from_heading,
            |offset| note.rect.y + note.rect.h - NOTE_CARD_PADDING * note.scale + offset,
        );
        state.camera = EdgelessCamera::new(0.0, pan, 1.0);
        state.camera_initialized = true;
        state.capture_keep_ids = self.capturing.then(|| ["note".into()].into());
        if self.verify_overflow {
            let Some(crate::block_flow::FlowTextLayout::Rich(text)) =
                heading.body.text.as_ref().map(|text| &text.layout)
            else {
                panic!("expected a rich heading");
            };
            assert_eq!(text.lines().len(), 1);
            assert!(note.layout.blocks.len() >= 64);
            let transform = state
                .camera
                .to_transformation_matrix(point(px(0.0), px(0.0)));
            let viewport = Bounds::new(
                point(px(0.0), px(0.0)),
                size(px(WIDTH as f32), px(HEIGHT as f32)),
            );
            let inner = Bounds::new(
                point(px(0.0), px(body_y)),
                size(px(note.rect.w), px(note.rect.h - 2.0 * NOTE_CARD_PADDING)),
            );
            let visible = note_body::visible_blocks(
                &note.layout,
                viewport,
                inner,
                transform,
                window.scale_factor(),
                cx.text_system(),
            );
            assert!(
                visible.len() < note.layout.blocks.len(),
                "index fell back to all blocks"
            );
            assert_eq!(
                visible.first().map(|block| block.block_id.as_str()),
                Some("0"),
                "the heading has visible marks below its box"
            );
        }
        build_edgeless_layer_prepared(&mut state, scene, &input, window, vec![], true, [])
    }
}

fn render(view: NoteView, arabic_fixture: bool) -> RgbaImage {
    let platform = HeadlessPlatform::new(WIDTH, HEIGHT, 1.0);
    let app = Application::with_platform(platform.clone()).run_embedded(move |cx| {
        if arabic_fixture {
            let [inter, ..] = ui_tokens::bundled_font_bytes();
            let [arabic, _] = ui_tokens::bundled_script_font_bytes();
            cx.text_system()
                .add_fonts(vec![Cow::Borrowed(inter), Cow::Borrowed(arabic)])
                .unwrap();
        } else {
            crate::register_bundled_fonts(cx).unwrap();
        }
    });
    let window = app
        .update(|cx| {
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    point(px(0.0), px(0.0)),
                    size(px(WIDTH as f32), px(HEIGHT as f32)),
                ))),
                ..Default::default()
            };
            cx.open_window(options, |_, cx| cx.new(|_| view))
        })
        .unwrap();
    platform.windows()[0].request_frame();
    app.update(|cx| window.update(cx, |_, window, _| window.render_to_image().unwrap()))
        .unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn canvas_note_retains_ink_from_fifty_stacked_kasra_marks() {
    let text = format!("\u{0627}{}", "\u{0650}".repeat(50));
    let draw = |text: &str, capturing: bool| {
        render(
            NoteView {
                snapshot: snapshot(text, 1.0, false),
                pan_from_heading: 180.0,
                pan_below_inner: None,
                verify_overflow: !text.is_empty() && !capturing,
                capturing,
            },
            true,
        )
    };
    let full = draw(&text, true);
    let culled = draw(&text, false);
    let blank = draw("", false);
    let saw_mark =
        (1..WIDTH - 1).any(|x| (0..HEIGHT).any(|y| full.get_pixel(x, y) != blank.get_pixel(x, y)));
    assert!(
        saw_mark,
        "Noto Sans Arabic must paint ink 180 px below the heading"
    );
    assert_eq!(
        culled
            .pixels()
            .zip(full.pixels())
            .filter(|(a, b)| a != b)
            .count(),
        0,
        "culled pixels must match the full paint",
    );
}

#[test]
fn canvas_note_paints_the_same_inner_pixels_at_half_double_and_collapsed_scales() {
    for (scale, collapsed) in [(0.5, false), (2.0, false), (1.0, true)] {
        let draw = |capturing| {
            render(
                NoteView {
                    snapshot: snapshot("Heading", scale, collapsed),
                    pan_from_heading: -4.0,
                    pan_below_inner: None,
                    verify_overflow: false,
                    capturing,
                },
                false,
            )
        };
        assert_eq!(
            draw(false),
            draw(true),
            "scale {scale}, collapsed {collapsed}"
        );
    }
}

#[test]
fn canvas_note_matches_full_paint_in_the_padding_below_the_fold() {
    let draw = |capturing| {
        render(
            NoteView {
                snapshot: snapshot("Heading", 1.0, true),
                pan_from_heading: 0.0,
                pan_below_inner: Some(10.0),
                verify_overflow: false,
                capturing,
            },
            false,
        )
    };
    let culled = draw(false);
    let full = draw(true);
    // Compare inside the white card, away from its rounded bottom and the canvas grid.
    for y in 0..8 {
        for x in 24..WIDTH - 24 {
            assert_eq!(culled.get_pixel(x, y), full.get_pixel(x, y));
        }
    }
}
