//! Home content viewport and inline navigation tree.

use ui::prelude::FluentBuilder;
use ui::{
    Context, Direction, InteractiveElement, IntoElement, ParentElement, StatefulInteractiveElement,
    Styled, div, px, svg,
};
use ui_kit::LogicalStyled;
use ui_tokens::icons;

use crate::{
    contributions::{DocScope, HeaderAction},
    home_model::{
        DENSE_AT, HEADER_H, HomeGeometry, HomeRow, HomeRowAction, HomeSection, ROW_H, TOP_H,
        activate_home_row, clamp_scroll, home_model, recent_max_scroll,
    },
    state::MobileAppState,
};

use super::{
    A11yBoundsMap, MobileFlexExt, MobilePalette, MobileShellView, a11y_bounds_probe,
    home_header::{floating_header, scrolling_header},
    recent_cards::recent_cards,
    row_dir,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn render_home(
    state: &mut MobileAppState,
    header_actions: &[HeaderAction],
    scope: Option<&DocScope>,
    width: f32,
    available_height: f32,
    palette: MobilePalette,
    dir: Direction,
    bounds: &A11yBoundsMap,
    cx: &mut Context<MobileShellView>,
) -> impl IntoElement {
    let model = home_model(state);
    let geometry = HomeGeometry::new(
        (available_height - HEADER_H).max(0.0),
        state.home_scroll_y,
        &model,
    );
    state.home_scroll_y = geometry.scroll_y;
    state.home.recent_scroll_x = clamp_scroll(
        state.home.recent_scroll_x,
        recent_max_scroll(model.recent.len(), width),
    );
    let dense = geometry.scroll_y >= DENSE_AT;
    let window = geometry.tree_window(model.rows.len());
    state
        .active_workspace()
        .derived
        .record_home_mounted_rows(window.visible_range.len());
    let mut content = div()
        .relative()
        .top(px(-geometry.scroll_y))
        .w_full()
        .flex()
        .flex_col()
        .flex_shrink(0.0);
    if geometry.visible(0.0, TOP_H) {
        content = content.child(scrolling_header(
            state, dense, geometry, palette, dir, bounds, cx,
        ));
    } else {
        content = content.child(spacer(TOP_H));
    }
    if geometry.tree_top > TOP_H {
        if geometry.visible(TOP_H, geometry.tree_top - TOP_H) {
            content = content.child(recent_cards(
                state, &model, width, geometry, palette, dir, bounds, cx,
            ));
        } else {
            content = content.child(spacer(geometry.tree_top - TOP_H));
        }
    }
    content = content.child(spacer(window.leading_spacer));
    for idx in window.visible_range {
        let visible = geometry.contains(geometry.tree_top + idx as f32 * ROW_H, ROW_H);
        content = content.child(render_row(
            &model.rows[idx],
            width,
            visible,
            palette,
            dir,
            bounds,
            cx,
        ));
    }
    content = content.child(spacer(window.trailing_spacer + 16.0));

    div()
        .id("mobile.home")
        .w_full()
        .flex_1()
        .min_h(px(0.0))
        .flex()
        .flex_col()
        .child(floating_header(
            state,
            header_actions,
            scope,
            dense,
            palette,
            dir,
            bounds,
            cx,
        ))
        .child(
            div()
                .id("mobile.home.scroll")
                .snapshot("mobile.home.scroll", Some("mobile.shell.root"))
                .relative()
                .w_full()
                .flex_1()
                .min_h(px(0.0))
                .overflow_hidden()
                .on_scroll(cx.listener(move |this, event: &ui::ScrollEvent, _, cx| {
                    let delta = event.delta.pixel_delta(px(32.0));
                    let dx: f32 = delta.x.into();
                    let dy: f32 = delta.y.into();
                    if dy.abs() > dx.abs() && !event.modifiers.shift {
                        this.state.home_scroll_y =
                            clamp_scroll(this.state.home_scroll_y - dy, geometry.max_scroll);
                        cx.notify();
                    }
                }))
                .child(content),
        )
}

fn spacer(height: f32) -> ui::Div {
    div().h(px(height)).flex_shrink(0.0)
}

/// Inline padding of the navigation list (`0.27.5` mobile navigation `list`, `padding: 0 8px`).
const LIST_PAD: f32 = 8.0;
/// Width of a nesting level (`rowIndent`, `20px` per level below the first).
const LEVEL_INDENT: f32 = 20.0;

#[allow(clippy::too_many_arguments)]
pub(super) fn section_header(
    section: HomeSection,
    title: &str,
    expanded: bool,
    visible: bool,
    palette: MobilePalette,
    dir: Direction,
    bounds: &A11yBoundsMap,
    cx: &mut Context<MobileShellView>,
) -> ui::Stateful<ui::Div> {
    let id = section.id();
    let toggle_id = format!("{id}.toggle");
    // `CollapsibleSectionTrigger`: the `headlineRegular` title and, `2px` after it, the
    // `16px` `ToggleRightIcon` in `icon/tertiary`, turned `90deg` while the section is open.
    // A closed section points its toggle to the inline end, also in a right-to-left layout.
    row_dir(dir)
        .id(id)
        .when(visible, |el| el.snapshot(id, Some("mobile.home.scroll")))
        .relative()
        .w_full()
        .h(px(ROW_H))
        .flex_shrink(0.0)
        .ps(px(LIST_PAD + 16.0), dir)
        .pe(px(LIST_PAD + 16.0), dir)
        .gap(px(2.0))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.state.toggle_home_section(section);
            cx.notify();
        }))
        .child(a11y_bounds_probe(id, bounds.clone()))
        .child(
            div()
                .min_w(px(0.0))
                .truncate()
                .text_size(px(17.0))
                .line_height(px(22.0))
                .font_weight(ui::FontWeight::SEMIBOLD)
                .text_color(palette.text_primary)
                .child(title.to_owned()),
        )
        .child(
            div()
                .id(toggle_id.clone())
                .when(visible, |el| {
                    el.snapshot(toggle_id, Some("mobile.home.scroll"))
                })
                .size(px(16.0))
                .flex_shrink(0.0)
                .mt(px(1.0))
                .child(
                    svg()
                        .data(if expanded {
                            icons::TOGGLE_DOWN.svg.as_bytes()
                        } else {
                            icons::TOGGLE_RIGHT.svg.as_bytes()
                        })
                        .size(px(16.0))
                        .mirror_in_rtl(!expanded)
                        .text_color(palette.icon_tertiary),
                ),
        )
}

fn render_row(
    row: &HomeRow,
    width: f32,
    visible: bool,
    palette: MobilePalette,
    dir: Direction,
    bounds: &A11yBoundsMap,
    cx: &mut Context<MobileShellView>,
) -> ui::AnyElement {
    if let HomeRowAction::Section(section, expanded) = row.action {
        return section_header(
            section, &row.title, expanded, visible, palette, dir, bounds, cx,
        )
        .into_any_element();
    }
    let id = &row.id;
    let can_activate = !matches!(row.action, HomeRowAction::None);
    let indent = (row.depth as f32 * LEVEL_INDENT).min((width - 120.0).max(0.0));
    let icon = match &row.action {
        HomeRowAction::Folder(..)
        | HomeRowAction::Navigate(affine_client::NavTarget::Folder(_)) => {
            Some(tree_icon(icons::FOLDER, palette))
        }
        HomeRowAction::OpenDoc(_, _, doc_icon) => Some(tree_icon(doc_icon.icon_def(), palette)),
        HomeRowAction::Tag(_, color) => Some(tag_dot_icon(palette.tag_dot_color(color.as_deref()))),
        HomeRowAction::Navigate(affine_client::NavTarget::Tag(_)) => {
            Some(tag_dot_icon(palette.tag_dot_color(None)))
        }
        HomeRowAction::Navigate(_) => Some(tree_icon(icons::VIEW_LAYERS, palette)),
        _ => None,
    };
    // The collapse arrow of `NavigationPanelTreeNode` at the end of the row: a `16px`
    // `ArrowDownSmallIcon`, turned `-90deg` while the node is collapsed. A collapsed arrow
    // points to the inline end, as the mirrored right-to-left layout of this shell needs.
    let arrow = match row.action {
        HomeRowAction::Folder(_, expanded) => {
            let arrow_id = format!("{id}.toggle");
            Some(
                div()
                    .id(arrow_id.clone())
                    .when(visible, |el| {
                        el.snapshot(arrow_id, Some("mobile.home.scroll"))
                    })
                    .size(px(16.0))
                    .flex_shrink(0.0)
                    .child(
                        svg()
                            .data(if expanded {
                                icons::ARROW_DOWN_SMALL.svg.as_bytes()
                            } else {
                                icons::ARROW_RIGHT_SMALL.svg.as_bytes()
                            })
                            .size(px(16.0))
                            .mirror_in_rtl(!expanded)
                            .text_color(palette.icon_primary),
                    ),
            )
        }
        _ => None,
    };
    let divider_id = format!("{id}.divider");
    // `itemRoot`: `8px` padding, `12px` gaps, and a `0.5px` `borderColor` line along its
    // bottom edge from the start of the indented node to the end of the list.
    let item = row_dir(dir)
        .relative()
        .size_full()
        .px(px(8.0))
        .gap(px(12.0))
        .children(icon)
        .child(
            div()
                .flex_1()
                .min_w(px(0.0))
                .truncate()
                .align_start_for(dir)
                .text_size(px(17.0))
                .line_height(px(22.0))
                .text_color(if can_activate {
                    palette.text_primary
                } else {
                    palette.text_secondary
                })
                .child(row.title.clone()),
        )
        .children(arrow)
        .child(
            div()
                .id(divider_id.clone())
                .when(visible, |el| {
                    el.snapshot(divider_id, Some("mobile.home.scroll"))
                })
                .absolute()
                .bottom(px(0.0))
                .inset_s(px(0.0), dir)
                .inset_e(px(0.0), dir)
                .h(px(0.5))
                .bg(palette.border),
        );
    let mut el = div()
        .id(id.clone())
        .when(visible, |el| {
            el.snapshot(id.clone(), Some("mobile.home.scroll"))
        })
        .relative()
        .w_full()
        .h(px(ROW_H))
        .flex_shrink(0.0)
        .ps(px(LIST_PAD + indent), dir)
        .pe(px(LIST_PAD), dir);
    if can_activate {
        let action = row.action.clone();
        el = el
            .on_click(cx.listener(move |this, _, _, cx| {
                activate_home_row(&mut this.state, &action);
                cx.notify();
            }))
            .child(a11y_bounds_probe(id.clone(), bounds.clone()));
    }
    el.child(item).into_any_element()
}

/// A `24px` icon in the `32px` `iconContainer` of a node.
fn tree_icon(icon: icons::IconDef, palette: MobilePalette) -> ui::AnyElement {
    icon_container(
        svg()
            .data(icon.svg.as_bytes())
            .size(px(24.0))
            .text_color(palette.icon_primary)
            .into_any_element(),
    )
}

/// The `14px` round color dot of a tag (`tagIcon`) in the `32px` `iconContainer`.
fn tag_dot_icon(color: ui::Hsla) -> ui::AnyElement {
    icon_container(
        div()
            .size(px(14.0))
            .rounded(px(7.0))
            .bg(color)
            .into_any_element(),
    )
}

fn icon_container(child: ui::AnyElement) -> ui::AnyElement {
    div()
        .size(px(32.0))
        .flex_shrink(0.0)
        .flex()
        .items_center()
        .justify_center()
        .child(child)
        .into_any_element()
}
