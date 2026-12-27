//! Free self-hosted OSS gating tests for the workspace license page and the admin modal
//! capability probe / delayed reply self-healing paths.

use super::{
    license_write::{
        ACTIVATE, DEACTIVATE, KEY_INPUT, has, installed, license_page_with_caps, text,
    },
    *,
};
use crate::admin_modal::{AdminPorts, AdminTab, tests::Fake as StubAdmin};

#[test]
fn free_oss_license_page_hides_controls_and_shows_pro_image_contact_notice() {
    let owner = Rc::new(RefCell::new(MockState {
        is_owner: true,
        ..MockState::default()
    }));
    // Free OSS: SelfhostedOss without SelfhostedPro
    let (session, billing, _) = license_page_with_caps(Some(installed(None)), &owner, true, false);
    assert!(
        has(&session, "desktop.settings.license.oss_notice"),
        "free OSS shows static Pro image notice"
    );
    assert_eq!(
        text(&session, "desktop.settings.license.oss_notice").as_deref(),
        Some("Contact us for Pro image access")
    );
    assert!(has(&session, "desktop.settings.license.contact"));
    assert!(
        !has(&session, KEY_INPUT),
        "free OSS hides license key input"
    );
    assert!(!has(&session, ACTIVATE), "free OSS hides activate button");
    assert!(
        !has(&session, "desktop.settings.license.upload"),
        "free OSS hides upload button"
    );
    assert!(
        !has(&session, DEACTIVATE),
        "free OSS hides deactivate button"
    );
    session.shell(|view, _, cx| {
        assert!(view.license_write_key().is_none());
        // Defense-in-depth: direct fetch_billing(License) must stay a no-op for Free OSS
        view.fetch_billing(crate::cloud::BillingTarget::License, 0, 1, cx);
    });
    settle(&session);
    let calls = billing.borrow().calls.clone();
    assert!(
        !calls.iter().any(|call| call.starts_with("license:")),
        "free OSS skips workspace license fetch: {calls:?}"
    );

    // Legacy 0.27.5 self-hosted (neither flag): remains ungated
    let (legacy, legacy_billing, _) = license_page_with_caps(None, &owner, false, false);
    assert!(!has(&legacy, "desktop.settings.license.oss_notice"));
    assert!(has(&legacy, KEY_INPUT));
    assert!(
        legacy_billing
            .borrow()
            .calls
            .iter()
            .any(|call| call.starts_with("license:")),
        "legacy 0.27.5 still loads workspace license"
    );
}

#[test]
fn admin_unknown_capabilities_probe_and_delayed_reply_self_heals_without_crosstalk() {
    let run_case = |caps: ServerCapabilities, close_before_reply: bool| {
        let billing = Rc::new(RefCell::new(BillingMock {
            caps: Some(caps),
            ..BillingMock::default()
        }));
        let session = billing_session(&billing, true, false);
        let admin = StubAdmin::default();
        billing.borrow_mut().calls.clear();
        hold(true);
        session.shell(|view, _, cx| {
            for s in &mut view.cloud.servers {
                s.capabilities = None;
                s.captcha_required = None;
            }
            view.cloud.billing = Default::default();
            view.admin.attach(AdminPorts {
                admin: Box::new(admin.clone()),
                setup: Box::new(admin.clone()),
            });
            let scope = test_scope();
            let epoch = view.cloud.session_epochs.get(&scope).copied().unwrap_or(1);
            view.cloud.admin_viewers.insert(scope, (epoch, true));
            view.open_admin_panel(cx);
        });
        settle(&session);
        // Unknown while probe is held: triggered probe, fail-closed on import/license/mail_delivery
        assert!(billing.borrow().calls.iter().any(|c| c == "caps"));
        assert!(!has(&session, "desktop.admin.accounts.import"));
        session.shell(|view, _, cx| view.select_admin_tab(AdminTab::Settings, cx));
        settle(&session);
        assert_eq!(
            admin
                .calls()
                .iter()
                .filter(|c| *c == "mail_delivery")
                .count(),
            0,
            "unknown capabilities must not query mail_delivery"
        );
        if close_before_reply {
            session.shell(|view, window, cx| view.dismiss_modal(window, cx));
            settle(&session);
        }
        // Release delayed capability probe
        hold(false);
        settle(&session);
        (session, admin.calls())
    };

    // Case A: delayed SelfhostedPro reply self-heals Settings (1 mail_delivery) & unlocks CSV/About
    let pro = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: false,
        has_selfhosted_pro: true,
    };
    let (session, calls_pro) = run_case(pro, false);
    assert_eq!(
        calls_pro.iter().filter(|c| *c == "mail_delivery").count(),
        1,
        "delayed Pro reply dispatches mail_delivery once"
    );
    session.shell(|view, _, cx| view.select_admin_tab(AdminTab::Accounts, cx));
    settle(&session);
    assert!(has(&session, "desktop.admin.accounts.import"));
    session.shell(|view, _, cx| view.select_admin_tab(AdminTab::About, cx));
    settle(&session);
    assert_eq!(
        text(&session, "desktop.admin.about.license").as_deref(),
        Some("No server-wide license")
    );

    // Case B: delayed 0.27.5 reply (no flags) also self-heals Settings
    let legacy = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: false,
        has_selfhosted_pro: false,
    };
    let (_, calls_legacy) = run_case(legacy, false);
    assert_eq!(
        calls_legacy
            .iter()
            .filter(|c| *c == "mail_delivery")
            .count(),
        1
    );

    // Case C: delayed SelfhostedOss reply keeps 0 mail_delivery and shows static Pro notice
    let oss = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: true,
        has_selfhosted_pro: false,
    };
    let (session_oss, calls_oss) = run_case(oss, false);
    assert_eq!(
        calls_oss.iter().filter(|c| *c == "mail_delivery").count(),
        0
    );
    session_oss.shell(|view, _, cx| view.select_admin_tab(AdminTab::About, cx));
    settle(&session_oss);
    assert_eq!(
        text(&session_oss, "desktop.admin.about.license").as_deref(),
        Some("Contact us for Pro image access")
    );

    // Case D: closing admin modal before delayed Pro reply prevents stale mail_delivery dispatch
    let (_, calls_closed) = run_case(pro, true);
    assert_eq!(
        calls_closed
            .iter()
            .filter(|c| *c == "mail_delivery")
            .count(),
        0,
        "closed modal must not dispatch mail_delivery on late probe"
    );
}

#[test]
fn admin_cross_tab_delayed_reply_backfills_mail_delivery_once_on_return_to_settings() {
    let run_cross_tab = |caps: ServerCapabilities| {
        let billing = Rc::new(RefCell::new(BillingMock {
            caps: Some(caps),
            ..BillingMock::default()
        }));
        let session = billing_session(&billing, true, false);
        let admin = StubAdmin::default();
        billing.borrow_mut().calls.clear();
        hold(true);
        session.shell(|view, _, cx| {
            for s in &mut view.cloud.servers {
                s.capabilities = None;
                s.captcha_required = None;
            }
            view.cloud.billing = Default::default();
            view.admin.attach(AdminPorts {
                admin: Box::new(admin.clone()),
                setup: Box::new(admin.clone()),
            });
            let scope = test_scope();
            let epoch = view.cloud.session_epochs.get(&scope).copied().unwrap_or(1);
            view.cloud.admin_viewers.insert(scope, (epoch, true));
            view.open_admin_panel(cx);
        });
        settle(&session);
        // Visit Settings while Unknown: caches settings, 0 mail_delivery
        session.shell(|view, _, cx| view.select_admin_tab(AdminTab::Settings, cx));
        settle(&session);
        assert_eq!(
            admin
                .calls()
                .iter()
                .filter(|c| *c == "mail_delivery")
                .count(),
            0
        );
        // Switch away to About before the delayed capability reply lands
        session.shell(|view, _, cx| view.select_admin_tab(AdminTab::About, cx));
        settle(&session);
        hold(false);
        settle(&session);
        // Return to Settings twice: Allowed backfills mail_delivery exactly once; FreeOss stays 0
        for _ in 0..2 {
            session.shell(|view, _, cx| view.select_admin_tab(AdminTab::Settings, cx));
            settle(&session);
            session.shell(|view, _, cx| view.select_admin_tab(AdminTab::About, cx));
            settle(&session);
        }
        admin
            .calls()
            .iter()
            .filter(|c| *c == "mail_delivery")
            .count()
    };

    let pro = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: false,
        has_selfhosted_pro: true,
    };
    let legacy = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: false,
        has_selfhosted_pro: false,
    };
    let oss = ServerCapabilities {
        deployment: ServerDeployment::Selfhosted,
        has_payment: false,
        has_selfhosted_oss: true,
        has_selfhosted_pro: false,
    };
    assert_eq!(run_cross_tab(pro), 1);
    assert_eq!(run_cross_tab(legacy), 1);
    assert_eq!(run_cross_tab(oss), 0);
}

#[test]
#[ignore = "writes screenshots"]
fn license_oss_vs_pro_screenshots() {
    let out = std::path::PathBuf::from(
        std::env::var("W18P_SHOTS").unwrap_or_else(|_| "w18p-shots".into()),
    );
    std::fs::create_dir_all(&out).expect("screenshot directory");
    let owner = Rc::new(RefCell::new(MockState {
        is_owner: true,
        ..MockState::default()
    }));
    for (tag, is_oss) in [("oss", true), ("pro", false)] {
        let (session, _, _) = license_page_with_caps(None, &owner, is_oss, !is_oss);
        session.window.request_frame();
        session.shell(|_, window, _| {
            window
                .render_to_image()
                .expect("offscreen render")
                .save(out.join(format!("license-{tag}.png")))
                .expect("save license shot");
        });
    }
}
