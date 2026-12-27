//! Option edit submenu (rename, delete, recolor) for `Select` / `Multi-select` tag pickers,
//! aligned 1:1 with BlockSuite `0.27.5` `MultiTagSelect._clickItemOption` and `colors.ts`.

use blocksuite_playground_doc::read::{DatabaseColumn, DatabaseData};

use crate::{
    block_flow::{FlowRect, InlineAlign, InlineStyle},
    i18n::Key,
    scroll::snap_device_pixel,
    theme::{FONT_SANS, IconPaint},
};

use super::{
    ActiveCellEditor, AuthoringActionResult, DatabaseAuthoringHit, DatabaseAuthoringHitKind,
    DatabaseFlowState, DatabasePopoverSnapshotNode, DatabasePrim, DbRenderCtx, OPTION_MENU_INPUT_H,
    OPTION_MENU_PAD, SelectPopoverOutput, resolve_tag_color, token_color,
};

const OPTION_MENU_WIDTH: f32 = 260.0;
const OPTION_MENU_ROW_H: f32 = 30.0;
const OPTION_MENU_ROW_GAP: f32 = 4.0;
const OPTION_MENU_ROW_STRIDE: f32 = OPTION_MENU_ROW_H + OPTION_MENU_ROW_GAP;
const OPTION_MENU_DIV_MARGIN: f32 = 4.0;
const OPTION_MENU_DIV_H: f32 = 1.0;
const OPTION_MENU_FONT_PX: f32 = 14.0;
const OPTION_MENU_SWATCH_SIZE: f32 = 20.0;
const OPTION_MENU_ICON_SIZE: f32 = 16.0;

/// Exact 10 tag colors from BlockSuite `0.27.5` `data-view/src/core/component/tags/colors.ts`.
pub(super) const OPTION_MENU_COLORS: [(&str, &str, Key); 10] = [
    (
        "var(--affine-v2-chip-label-red)",
        "var(--affine-tag-red)",
        Key::EditorEdgelessColorRed,
    ),
    (
        "var(--affine-v2-chip-label-magenta)",
        "var(--affine-tag-pink)",
        Key::EditorEdgelessColorMagenta,
    ),
    (
        "var(--affine-v2-chip-label-orange)",
        "var(--affine-tag-orange)",
        Key::EditorEdgelessColorOrange,
    ),
    (
        "var(--affine-v2-chip-label-yellow)",
        "var(--affine-tag-yellow)",
        Key::EditorEdgelessColorYellow,
    ),
    (
        "var(--affine-v2-chip-label-green)",
        "var(--affine-tag-green)",
        Key::EditorEdgelessColorGreen,
    ),
    (
        "var(--affine-v2-chip-label-teal)",
        "var(--affine-tag-teal)",
        Key::EditorTableAxisMenuColorTeal,
    ),
    (
        "var(--affine-v2-chip-label-blue)",
        "var(--affine-tag-blue)",
        Key::EditorEdgelessColorBlue,
    ),
    (
        "var(--affine-v2-chip-label-purple)",
        "var(--affine-tag-purple)",
        Key::EditorEdgelessColorPurple,
    ),
    (
        "var(--affine-v2-chip-label-grey)",
        "var(--affine-tag-gray)",
        Key::EditorEdgelessColorGrey,
    ),
    (
        "var(--affine-v2-chip-label-white)",
        "var(--affine-tag-white)",
        Key::EditorEdgelessColorWhite,
    ),
];

fn option_color_matches(stored: &str, v2: &str, legacy: &str) -> bool {
    let trimmed = stored.trim();
    trimmed == v2 || trimmed == legacy
}

fn option_menu_full_height() -> f32 {
    let colors_h = OPTION_MENU_COLORS.len() as f32 * OPTION_MENU_ROW_H
        + (OPTION_MENU_COLORS.len().saturating_sub(1)) as f32 * OPTION_MENU_ROW_GAP;
    OPTION_MENU_PAD
        + OPTION_MENU_INPUT_H
        + OPTION_MENU_ROW_GAP
        + OPTION_MENU_ROW_H
        + OPTION_MENU_DIV_MARGIN * 2.0
        + OPTION_MENU_DIV_H
        + colors_h
        + OPTION_MENU_PAD
}

#[allow(clippy::too_many_arguments)]
pub(super) fn layout_option_menu(
    ctx: &DbRenderCtx<'_>,
    col: &DatabaseColumn,
    editor: &ActiveCellEditor,
    option_id: &str,
    max_width: f32,
    height_limit: f32,
    fit_option_menu: bool,
    place: impl FnOnce((f32, f32)) -> FlowRect,
    prims: &mut Vec<DatabasePrim>,
    authoring_hits: &mut Vec<DatabaseAuthoringHit>,
    snapshots: &mut Vec<DatabasePopoverSnapshotNode>,
) -> Option<SelectPopoverOutput> {
    let full_h = option_menu_full_height();
    let desired_size = (
        OPTION_MENU_WIDTH.min(max_width),
        full_h.min(height_limit.max(0.0)),
    );
    let pop_rect = place(desired_size);
    let pad = OPTION_MENU_PAD;
    let content_w = (pop_rect.w - 2.0 * pad).max(1.0);
    let input_rect = FlowRect::new(
        pop_rect.x + pad,
        pop_rect.y + pad,
        content_w,
        OPTION_MENU_INPUT_H,
    );
    if input_rect.bottom() + pad > pop_rect.bottom() {
        return None;
    }

    let panel_bg = token_color(
        ctx,
        "--affine-v2-layer-background-overlayPanel",
        ctx.palette.panel,
    );
    let border = ctx.inside_border();
    prims.push(DatabasePrim::Quad {
        rect: pop_rect,
        fill: Some(panel_bg),
        border: Some(border),
        radius: 8.0,
        dashed: false,
    });
    prims.push(DatabasePrim::Quad {
        rect: input_rect,
        fill: Some(ctx.palette.background),
        border: Some(ctx.palette.brand),
        radius: 4.0,
        dashed: false,
    });
    if editor.select_filter.is_empty() {
        let placeholder = Key::EditorCommonUntitled.t(ctx.locale);
        prims.push(ctx.single_line_clipped(
            placeholder,
            InlineStyle::new(
                FONT_SANS,
                OPTION_MENU_FONT_PX,
                400.0,
                ctx.palette.text_secondary,
            ),
            input_rect.x + 6.0,
            input_rect.y,
            (input_rect.w - 12.0).max(1.0),
            input_rect.h,
            InlineAlign::Left,
        ));
    }
    snapshots.push(DatabasePopoverSnapshotNode {
        suffix: "select.option_menu".into(),
        rect: pop_rect,
        text: None,
        focused: false,
        ..Default::default()
    });
    snapshots.push(DatabasePopoverSnapshotNode {
        suffix: "select.option_menu.input".into(),
        rect: input_rect,
        text: Some(editor.select_filter.clone()),
        focused: true,
        ..Default::default()
    });

    let inner_bottom = pop_rect.bottom() - pad;
    let fits = |rect: FlowRect| !fit_option_menu || rect.bottom() <= inner_bottom + 0.5;

    // `Delete` destructive action row (`menu.action({ name: 'Delete', prefix: DeleteIcon(), class: 'delete-item' })`).
    let delete_rect = FlowRect::new(
        input_rect.x,
        input_rect.bottom() + OPTION_MENU_ROW_GAP,
        content_w,
        OPTION_MENU_ROW_H,
    );
    if fits(delete_rect) && delete_rect.bottom() <= inner_bottom + 0.5 {
        let (bg, icon_color, ink) = ctx.menu_item_colors(delete_rect, true);
        if let Some(fill) = bg {
            prims.push(DatabasePrim::Quad {
                rect: delete_rect,
                fill: Some(fill),
                border: None,
                radius: 4.0,
                dashed: false,
            });
        }
        prims.push(DatabasePrim::Icon {
            rect: FlowRect::new(
                delete_rect.x + 6.0,
                delete_rect.y + (OPTION_MENU_ROW_H - OPTION_MENU_ICON_SIZE) * 0.5,
                OPTION_MENU_ICON_SIZE,
                OPTION_MENU_ICON_SIZE,
            ),
            icon: IconPaint::from_def(&ui_tokens::icons::DELETE),
            color: icon_color,
        });
        let delete_label = Key::EditorCommonDelete.t(ctx.locale);
        prims.push(ctx.single_line_clipped(
            delete_label,
            InlineStyle::new(FONT_SANS, OPTION_MENU_FONT_PX, 400.0, ink),
            delete_rect.x + 30.0,
            delete_rect.y,
            (delete_rect.w - 36.0).max(1.0),
            delete_rect.h,
            InlineAlign::Left,
        ));
        authoring_hits.push(DatabaseAuthoringHit {
            rect: delete_rect,
            kind: DatabaseAuthoringHitKind::SelectDeleteOption {
                column_id: editor.column_id.clone(),
                option_id: option_id.to_string(),
            },
            scrolls_x: false,
        });
        snapshots.push(DatabasePopoverSnapshotNode {
            suffix: "select.option_menu.delete".into(),
            rect: delete_rect,
            text: Some(delete_label.to_string()),
            focused: false,
            ..Default::default()
        });
    } else {
        return Some(SelectPopoverOutput {
            bounds: pop_rect,
            input_rect: Some(input_rect),
            max_scroll: 0.0,
            list_h: 0.0,
            filtered_len: 0,
            hit_nav_indices: Vec::new(),
        });
    }

    // Color group divider + scrollable 10-color list (`menu.group({ name: 'color', items })`).
    let div_y = delete_rect.bottom() + OPTION_MENU_DIV_MARGIN;
    let list_top = div_y + OPTION_MENU_DIV_H + OPTION_MENU_DIV_MARGIN;
    let visible_list_h = (inner_bottom - list_top).max(0.0);
    if visible_list_h < OPTION_MENU_ROW_H {
        return Some(SelectPopoverOutput {
            bounds: pop_rect,
            input_rect: Some(input_rect),
            max_scroll: 0.0,
            list_h: 0.0,
            filtered_len: 0,
            hit_nav_indices: Vec::new(),
        });
    }

    prims.push(DbRenderCtx::hairline(
        FlowRect::new(input_rect.x, div_y, content_w, OPTION_MENU_DIV_H),
        border,
    ));

    let total_list_h = OPTION_MENU_COLORS.len() as f32 * OPTION_MENU_ROW_H
        + (OPTION_MENU_COLORS.len().saturating_sub(1)) as f32 * OPTION_MENU_ROW_GAP;
    let max_scroll = (total_list_h - visible_list_h).max(0.0);
    let scroll_y = ctx
        .ui_state
        .authoring
        .select_scroll_y
        .clamp(0.0, max_scroll);
    let current_color = col
        .select_options()
        .into_iter()
        .find(|o| o.id == option_id)
        .map(|o| o.color)
        .unwrap_or_default();
    let is_touch = ctx.form_factor.is_touch_form_factor();

    for (i, &(color, old_color, label_key)) in OPTION_MENU_COLORS.iter().enumerate() {
        let row_y = snap_device_pixel(
            list_top + i as f32 * OPTION_MENU_ROW_STRIDE - scroll_y,
            ctx.window.scale_factor(),
        );
        let row_rect = FlowRect::new(input_rect.x, row_y, content_w, OPTION_MENU_ROW_H);
        if row_rect.y < list_top - 0.5 || row_rect.bottom() > inner_bottom + 0.5 {
            continue;
        }
        let hovered = !is_touch
            && ctx
                .pointer_in_view
                .is_some_and(|p| row_rect.contains(p.x.into(), p.y.into()));
        if hovered {
            prims.push(DatabasePrim::Quad {
                rect: row_rect,
                fill: Some(ctx.palette.hover),
                border: None,
                radius: 4.0,
                dashed: false,
            });
        }
        let (fill, _) = resolve_tag_color(color, ctx.theme);
        let swatch_rect = FlowRect::new(
            row_rect.x + 4.0,
            row_rect.y + (OPTION_MENU_ROW_H - OPTION_MENU_SWATCH_SIZE) * 0.5,
            OPTION_MENU_SWATCH_SIZE,
            OPTION_MENU_SWATCH_SIZE,
        );
        prims.push(DatabasePrim::Quad {
            rect: swatch_rect,
            fill: Some(fill),
            border: Some(border),
            radius: OPTION_MENU_SWATCH_SIZE * 0.5,
            dashed: false,
        });
        let selected = option_color_matches(&current_color, color, old_color);
        let name = label_key.t(ctx.locale);
        let trailing_reserve = if selected { 28.0 } else { 8.0 };
        prims.push(ctx.single_line_clipped(
            name,
            InlineStyle::new(
                FONT_SANS,
                OPTION_MENU_FONT_PX,
                400.0,
                ctx.palette.text_primary,
            ),
            row_rect.x + 32.0,
            row_rect.y,
            (row_rect.w - 32.0 - trailing_reserve).max(1.0),
            row_rect.h,
            InlineAlign::Left,
        ));
        if selected {
            prims.push(DatabasePrim::Icon {
                rect: FlowRect::new(
                    row_rect.right() - OPTION_MENU_ICON_SIZE - 6.0,
                    row_rect.y + (OPTION_MENU_ROW_H - OPTION_MENU_ICON_SIZE) * 0.5,
                    OPTION_MENU_ICON_SIZE,
                    OPTION_MENU_ICON_SIZE,
                ),
                icon: IconPaint::from_def(&ui_tokens::icons::DONE),
                color: ctx.palette.icon,
            });
        }
        authoring_hits.push(DatabaseAuthoringHit {
            rect: row_rect,
            kind: DatabaseAuthoringHitKind::SelectSaveOption {
                color: Some(color.into()),
            },
            scrolls_x: false,
        });
        snapshots.push(DatabasePopoverSnapshotNode {
            suffix: format!("select.option_menu.color.{i}"),
            rect: row_rect,
            text: Some(name.to_string()),
            focused: false,
            states: if selected {
                vec![("selected", ui_kit::SnapshotState::Flag(true))]
            } else {
                Vec::new()
            },
        });
    }

    Some(SelectPopoverOutput {
        bounds: pop_rect,
        input_rect: Some(input_rect),
        max_scroll,
        list_h: visible_list_h,
        filtered_len: OPTION_MENU_COLORS.len(),
        hit_nav_indices: Vec::new(),
    })
}

pub(crate) fn close_option_menu(flow: &mut DatabaseFlowState, block: &str) {
    let auth = flow.authoring_mut(block);
    auth.option_menu = None;
    auth.select_scroll_y = 0.0;
    if let Some(ed) = auth.active_cell.as_mut() {
        ed.select_filter.clear();
    }
}

pub fn save_option(
    page: &mut blocksuite_playground_doc::session::PageDocSession,
    flow: &mut DatabaseFlowState,
    block: &str,
    data: &DatabaseData,
    color: Option<&str>,
    now: u64,
) -> blocksuite_playground_doc::DocResult<AuthoringActionResult> {
    let auth = &flow.state_for(block).authoring;
    let mut mutated = false;
    if let Some(ed) = &auth.active_cell
        && let Some(id) = &auth.option_menu
        && let Some(opt) = data
            .columns
            .iter()
            .find(|c| c.id == ed.column_id)
            .and_then(|c| c.select_options().into_iter().find(|o| o.id == *id))
    {
        // Preserve the live option name unless the user typed a different non-empty name, so an
        // untyped `Enter`, blur, or color pick (or clearing the field before picking a color)
        // never overwrites a peer's rename or swallows a color change.
        let trimmed = ed.select_filter.trim();
        let name_typed = trimmed != auth.option_menu_name.trim();
        let label = if !name_typed || trimmed.is_empty() {
            opt.value.as_str()
        } else {
            trimmed
        };
        let next_color = color.unwrap_or(&opt.color);
        if label != opt.value || next_color != opt.color {
            mutated = page
                .upsert_database_select_option(block, &ed.column_id, id, label, next_color, now)?
                .is_some();
        }
    }
    close_option_menu(flow, block);
    Ok(AuthoringActionResult {
        handled: true,
        doc_mutated: mutated,
    })
}
