use blocksuite_playground_doc::read::BlockContent;
use ui::{AnyElement, Context, FontWeight, MouseButton, div, prelude::*, px};

use crate::{
    block_flow::FlowRect,
    i18n::Key,
    theme::{Palette, TYPOGRAPHY},
};

use super::{
    BlockToolbarSubmenu, BookmarkCardStyle, CARD_STYLE_MENU_SIZE, ChromeIcon, EmbedToolbarAction,
    MeasuredOverlayRect, OpenDocMenuConfig, OpenTarget, OverlayEvent, OverlayHost, OverlayScene,
    Overlays, TOOLBAR_CHROME_BTN_RADIUS, TOOLBAR_CHROME_ICON, TOOLBAR_MENU_MIN_W, TriggerKey,
    card_style_options, choice_row, chrome_icon, chrome_link_color, dismiss_submenu_outside,
    emit_val, icon, measured_toolbar_dropdown_body, mount_measured_dropdown,
    render_open_doc_dropdown, render_open_doc_single_button, render_open_doc_split_button,
    toolbar_icon_button,
};

impl Overlays {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_open_dropdown<V: OverlayHost>(
        &self,
        scene: &OverlayScene<'_>,
        rect: FlowRect,
        embed_same_doc: bool,
        block_id_owned: &str,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> (FlowRect, AnyElement) {
        render_open_doc_dropdown(
            self,
            scene,
            "embed",
            "embed-tb-open",
            rect,
            1.0,
            true,
            embed_same_doc,
            ui::snap_id!("overlay.embed_toolbar"),
            ui::snap_id!("overlay.embed_toolbar.open_menu"),
            OpenDocMenuConfig {
                target: OpenTarget::Doc,
                panel_id: "embed-open-menu",
                row_prefix: "embed-open",
                panel_snap: ui::snap_id!("overlay.embed_toolbar.open_menu"),
                active_snap: ui::snap_id!("overlay.embed_toolbar.open_menu.active_view"),
                new_tab_snap: ui::snap_id!("overlay.embed_toolbar.open_menu.new_tab"),
                split_snap: ui::snap_id!("overlay.embed_toolbar.open_menu.split_view"),
                peek_snap: ui::snap_id!("overlay.embed_toolbar.open_menu.center_peek"),
                active_event: OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action: EmbedToolbarAction::Open,
                },
                new_tab_event: OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action: EmbedToolbarAction::OpenInNewTab,
                },
                split_event: OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action: EmbedToolbarAction::OpenInSplitView,
                },
                peek_event: OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action: EmbedToolbarAction::OpenInCenterPeek,
                },
            },
            palette,
            cx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_open_button<V: OverlayHost>(
        scene: &OverlayScene<'_>,
        block_id_owned: &str,
        embed_same_doc: bool,
        open_menu_open: bool,
        btn: f32,
        open_btn_measure: Option<AnyElement>,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> AnyElement {
        let open_ev = OverlayEvent::EmbedToolbarAction {
            block_id: block_id_owned.to_string(),
            action: EmbedToolbarAction::Open,
        };
        if let Some(measure) = open_btn_measure {
            render_open_doc_split_button(
                "embed-tb-open",
                "embed-tb-open-menu",
                ui::snap_id!("overlay.embed_toolbar.open"),
                ui::snap_id!("overlay.embed_toolbar.open_menu_trigger"),
                ui::snap_id!("overlay.embed_toolbar"),
                OpenTarget::Doc,
                scene.locale,
                embed_same_doc,
                open_menu_open,
                true,
                btn,
                open_ev,
                OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action: EmbedToolbarAction::ToggleOpenMenu,
                },
                measure,
                palette,
                cx,
            )
        } else {
            render_open_doc_single_button(
                "embed-tb-open",
                ui::snap_id!("overlay.embed_toolbar.open"),
                ui::snap_id!("overlay.embed_toolbar"),
                OpenTarget::Doc,
                scene.locale,
                embed_same_doc,
                true,
                btn,
                open_ev,
                palette,
                cx,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_preview_button<V: OverlayHost>(
        kind_tag: &str,
        preview_label: String,
        preview_w: f32,
        btn: f32,
        block_id_owned: &str,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> AnyElement {
        let hover = palette.hover;
        let open_ev = OverlayEvent::EmbedToolbarAction {
            block_id: block_id_owned.to_string(),
            action: EmbedToolbarAction::Open,
        };
        let link_color = if kind_tag == "external" {
            chrome_link_color(palette)
        } else {
            palette.text_primary
        };
        div()
            .id("embed-tb-preview")
            .flex_none()
            .w(px(preview_w))
            .h(px(btn))
            .px(px(6.0))
            .rounded(px(TOOLBAR_CHROME_BTN_RADIUS))
            .overflow_hidden()
            .flex()
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.bg(hover))
            .text_size(px(TYPOGRAPHY.font_sm_px))
            .text_color(link_color)
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(emit_val(cx, open_ev))
            .snapshot(
                ui::snap_id!("overlay.embed_toolbar.preview"),
                Some(ui::snap_id!("overlay.embed_toolbar")),
            )
            .snapshot_text(&preview_label)
            .child(div().w_full().truncate().child(preview_label))
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_link_group<V: OverlayHost>(
        scene: &OverlayScene<'_>,
        copy_link_label: Option<&'static str>,
        has_edit: bool,
        link_count: usize,
        cursor_x: &mut f32,
        btn_y: f32,
        btn: f32,
        group_gap: f32,
        block_id_owned: &str,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> Vec<AnyElement> {
        let mut link_group = Vec::with_capacity(link_count);
        let copy_link = copy_link_label.map(|label| {
            (
                "embed-tb-copy-link",
                ui::snap_id!("overlay.embed_toolbar.copy_link"),
                label,
                icon("CopyIcon", TOOLBAR_CHROME_ICON, palette.icon).into_any_element(),
                EmbedToolbarAction::CopyLink,
            )
        });
        let edit = has_edit.then(|| {
            (
                "embed-tb-edit",
                ui::snap_id!("overlay.embed_toolbar.edit"),
                Key::EditorCommonEditDescription.t(scene.locale),
                chrome_icon(ChromeIcon::Edit, TOOLBAR_CHROME_ICON, palette.icon),
                EmbedToolbarAction::Edit,
            )
        });
        for (id, snap, label, glyph, action) in copy_link.into_iter().chain(edit) {
            link_group.push(toolbar_icon_button(
                id,
                snap,
                ui::snap_id!("overlay.embed_toolbar"),
                label,
                FlowRect::new(*cursor_x, btn_y, btn, btn),
                false,
                true,
                glyph,
                OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action,
                },
                palette,
                cx,
            ));
            *cursor_x += btn + group_gap;
        }
        link_group
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_trailing_controls<V: OverlayHost>(
        &mut self,
        scene: &OverlayScene<'_>,
        groups: &mut Vec<Vec<AnyElement>>,
        bar_clip: Option<FlowRect>,
        block_id_owned: &str,
        (open_menu_open, view_open, style_open, more_open): (bool, bool, bool, bool),
        (has_style, has_caption): (bool, bool),
        view_label: &'static str,
        (view_w, style_w, btn, btn_y, group_gap, sep_w): (f32, f32, f32, f32, f32, f32),
        cursor_x: &mut f32,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> AnyElement {
        let hover = palette.hover;
        let toggle_view_ev = if open_menu_open {
            OverlayEvent::EmbedToolbarAction {
                block_id: block_id_owned.to_string(),
                action: EmbedToolbarAction::OpenViewMenu,
            }
        } else {
            OverlayEvent::ToggleBlockSubmenu(BlockToolbarSubmenu::EmbedView(
                block_id_owned.to_string(),
            ))
        };
        let view_ink = if view_open {
            palette.brand
        } else {
            palette.text_primary
        };
        groups.push(vec![
            self.trigger_bounds.probe(
                TriggerKey::ToolbarButton("embed", "embed-tb-view"),
                scene.pane_origin,
                bar_clip,
                div()
                    .id("embed-tb-view")
                    .flex_none()
                    .w(px(view_w))
                    .h(px(btn))
                    .px(px(6.0))
                    .rounded(px(TOOLBAR_CHROME_BTN_RADIUS))
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(4.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .text_size(px(TYPOGRAPHY.font_xs_px))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(view_ink)
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .on_click(emit_val(cx, toggle_view_ev))
                    .snapshot(
                        ui::snap_id!("overlay.embed_toolbar.view"),
                        Some(ui::snap_id!("overlay.embed_toolbar")),
                    )
                    .snapshot_focused(view_open)
                    .snapshot_text(view_label)
                    .child(view_label)
                    .child(chrome_icon(ChromeIcon::ChevronDown, 12.0, view_ink))
                    .into_any_element(),
            ),
        ]);
        *cursor_x += view_w + group_gap + sep_w + group_gap;

        if has_style {
            let style_button = self.trigger_bounds.probe(
                TriggerKey::ToolbarButton("embed", "embed-tb-style"),
                scene.pane_origin,
                bar_clip,
                toolbar_icon_button(
                    "embed-tb-style",
                    ui::snap_id!("overlay.embed_toolbar.style"),
                    ui::snap_id!("overlay.embed_toolbar"),
                    Key::EditorCommonCardStyle.t(scene.locale),
                    FlowRect::new(*cursor_x, btn_y, btn, btn),
                    style_open,
                    true,
                    icon(
                        ui_tokens::icons::PALETTE.name,
                        TOOLBAR_CHROME_ICON,
                        palette.icon,
                    )
                    .into_any_element(),
                    OverlayEvent::ToggleBlockSubmenu(BlockToolbarSubmenu::EmbedStyle(
                        block_id_owned.to_string(),
                    )),
                    palette,
                    cx,
                ),
            );
            groups.push(vec![style_button]);
            *cursor_x += style_w + group_gap + sep_w + group_gap;
        }

        let cap_ink = if has_caption {
            palette.brand
        } else {
            palette.icon
        };
        groups.push(vec![toolbar_icon_button(
            "embed-tb-caption",
            ui::snap_id!("overlay.embed_toolbar.caption"),
            ui::snap_id!("overlay.embed_toolbar"),
            Key::EditorCommonCaption.t(scene.locale),
            FlowRect::new(*cursor_x, btn_y, btn, btn),
            has_caption,
            true,
            chrome_icon(ChromeIcon::Caption, TOOLBAR_CHROME_ICON, cap_ink),
            OverlayEvent::EmbedToolbarAction {
                block_id: block_id_owned.to_string(),
                action: EmbedToolbarAction::Caption,
            },
            palette,
            cx,
        )]);
        *cursor_x += btn + group_gap + sep_w + group_gap;

        let more_ink = if more_open {
            palette.brand
        } else {
            palette.icon
        };
        self.trigger_bounds.probe(
            TriggerKey::ToolbarButton("embed", "embed-tb-more"),
            scene.pane_origin,
            bar_clip,
            toolbar_icon_button(
                "embed-tb-more",
                ui::snap_id!("overlay.embed_toolbar.more"),
                ui::snap_id!("overlay.embed_toolbar"),
                Key::EditorCommonMore.t(scene.locale),
                FlowRect::new(*cursor_x, btn_y, btn, btn),
                more_open,
                true,
                chrome_icon(ChromeIcon::MoreVertical, TOOLBAR_CHROME_ICON, more_ink),
                OverlayEvent::ToggleBlockSubmenu(BlockToolbarSubmenu::EmbedMore(
                    block_id_owned.to_string(),
                )),
                palette,
                cx,
            ),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_view_menu<V: OverlayHost>(
        &mut self,
        scene: &OverlayScene<'_>,
        content: &BlockContent,
        kind_tag: &str,
        block_id_owned: &str,
        rect: FlowRect,
        vp: FlowRect,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> Option<AnyElement> {
        let Some(trigger) = self
            .trigger_bounds
            .take(&TriggerKey::ToolbarButton("embed", "embed-tb-view"))
        else {
            self.close_block_submenu();
            return None;
        };
        self.block_submenu_measure.set(MeasuredOverlayRect::Pending);
        // Every view a block can convert to; the current one is the selected row. An
        // external embed converts only when its URL is a web link.
        let current = match kind_tag {
            "linked" => EmbedToolbarAction::ConvertToCard,
            _ => EmbedToolbarAction::ConvertToEmbed,
        };
        let convertible = match content {
            BlockContent::ExternalEmbed { url, .. } => {
                crate::clipboard::sanitize::sanitize_url(url).is_some_and(|u| !u.starts_with('#'))
            }
            _ => true,
        };
        let rows: Vec<(&str, &str, bool, EmbedToolbarAction)> = [
            (
                "inline",
                Key::EditorCommonInlineView,
                EmbedToolbarAction::ConvertToInline,
            ),
            (
                "card",
                Key::EditorCommonCardView,
                EmbedToolbarAction::ConvertToCard,
            ),
            (
                "embed",
                Key::EditorCommonEmbedView,
                EmbedToolbarAction::ConvertToEmbed,
            ),
        ]
        .into_iter()
        .filter(|(_, _, action)| *action == current || convertible)
        .map(|(suffix, label, action)| (suffix, label.t(scene.locale), action == current, action))
        .collect();
        let mut panel = measured_toolbar_dropdown_body(
            "embed-view-menu",
            TOOLBAR_MENU_MIN_W,
            vp,
            1.0,
            true,
            ui::snap_id!("overlay.embed_toolbar.view_menu"),
            ui::snap_id!("overlay.embed_toolbar"),
            palette,
        );
        for (suffix, label, selected, action) in rows {
            panel = panel.child(choice_row(
                format!("embed-view-{suffix}"),
                ui::snap_id!("overlay.embed_toolbar.view.{suffix}"),
                ui::snap_id!("overlay.embed_toolbar.view_menu"),
                label,
                selected,
                OverlayEvent::EmbedToolbarAction {
                    block_id: block_id_owned.to_string(),
                    action,
                },
                palette,
                cx,
            ));
        }
        Some(mount_measured_dropdown(
            dismiss_submenu_outside(panel, rect, cx),
            trigger,
            TOOLBAR_MENU_MIN_W,
            vp,
            scene.direction,
            true,
            std::rc::Rc::clone(&self.block_submenu_measure),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_embed_style_menu<V: OverlayHost>(
        &mut self,
        scene: &OverlayScene<'_>,
        current_style: BookmarkCardStyle,
        block_id_owned: &str,
        rect: FlowRect,
        vp: FlowRect,
        palette: &Palette,
        cx: &mut Context<V>,
    ) -> Option<AnyElement> {
        let Some(trigger) = self
            .trigger_bounds
            .take(&TriggerKey::ToolbarButton("embed", "embed-tb-style"))
        else {
            self.close_block_submenu();
            return None;
        };
        self.block_submenu_measure.set(MeasuredOverlayRect::Pending);
        let panel = measured_toolbar_dropdown_body(
            "embed-style-menu",
            CARD_STYLE_MENU_SIZE.0,
            vp,
            1.0,
            true,
            ui::snap_id!("overlay.embed_toolbar.style_menu"),
            ui::snap_id!("overlay.embed_toolbar"),
            palette,
        )
        .child(card_style_options(
            ui::snap_id!("overlay.embed_toolbar.style_menu"),
            [
                ui::snap_id!("overlay.embed_toolbar.style.horizontal"),
                ui::snap_id!("overlay.embed_toolbar.style.list"),
            ],
            current_style,
            scene.locale,
            |style| OverlayEvent::EmbedToolbarAction {
                block_id: block_id_owned.to_string(),
                action: EmbedToolbarAction::SetStyle(style),
            },
            palette,
            cx,
        ));
        Some(mount_measured_dropdown(
            dismiss_submenu_outside(panel, rect, cx),
            trigger,
            CARD_STYLE_MENU_SIZE.0,
            vp,
            scene.direction,
            true,
            std::rc::Rc::clone(&self.block_submenu_measure),
        ))
    }
}
