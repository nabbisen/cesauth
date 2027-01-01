//! The tenancy console's pages (RFC 189): their texts, and the one word for
//! each status and role (§3.8).

use crate::billing::types::{SubscriptionLifecycle, SubscriptionStatus};
use crate::tenancy::types::{
    OrganizationRole, OrganizationStatus, TenantMembershipRole, TenantStatus,
};

use super::{Locale, MessageKey};

// No `_` arm in the six mappings: a new variant must be given its word here
// before anything builds.

pub fn tenant_status_key(status: TenantStatus) -> MessageKey {
    match status {
        TenantStatus::Pending   => MessageKey::TenantStatusPending,
        TenantStatus::Active    => MessageKey::TenantStatusActive,
        TenantStatus::Suspended => MessageKey::StatusSuspended,
        TenantStatus::Deleted   => MessageKey::TenantStatusDeleted,
    }
}

pub fn organization_status_key(status: OrganizationStatus) -> MessageKey {
    match status {
        OrganizationStatus::Active    => MessageKey::TenantStatusActive,
        OrganizationStatus::Suspended => MessageKey::StatusSuspended,
        OrganizationStatus::Deleted   => MessageKey::TenantStatusDeleted,
    }
}

pub fn subscription_lifecycle_key(lifecycle: SubscriptionLifecycle) -> MessageKey {
    match lifecycle {
        SubscriptionLifecycle::Trial => MessageKey::SubscriptionPhaseTrial,
        SubscriptionLifecycle::Paid  => MessageKey::SubscriptionPhasePaid,
        SubscriptionLifecycle::Grace => MessageKey::SubscriptionPhaseGrace,
    }
}

pub fn subscription_status_key(status: SubscriptionStatus) -> MessageKey {
    match status {
        SubscriptionStatus::Active    => MessageKey::TenantStatusActive,
        SubscriptionStatus::PastDue   => MessageKey::SubscriptionStatusPastDue,
        SubscriptionStatus::Cancelled => MessageKey::TenantDeletionStatusCancelled,
        SubscriptionStatus::Expired   => MessageKey::TenantInviteStatusExpired,
    }
}

pub fn tenant_membership_role_key(role: TenantMembershipRole) -> MessageKey {
    match role {
        TenantMembershipRole::Owner  => MessageKey::MembershipRoleOwner,
        TenantMembershipRole::Admin  => MessageKey::MembershipRoleAdmin,
        TenantMembershipRole::Member => MessageKey::MembershipRoleMember,
    }
}

pub fn organization_role_key(role: OrganizationRole) -> MessageKey {
    match role {
        OrganizationRole::Admin  => MessageKey::MembershipRoleAdmin,
        OrganizationRole::Member => MessageKey::MembershipRoleMember,
    }
}

pub(super) fn lookup_tenancy(key: &MessageKey, locale: Locale) -> Option<&'static str> {
    use MessageKey::*;
    Some(match key {
        ListShowMore => match locale {
            Locale::Ja => "さらに表示",
            Locale::En => "Show more",
        },
        TenantNotFound => match locale {
            Locale::Ja => "該当するテナントはありません。",
            Locale::En => "There is no such tenant.",
        },
        ConsoleSignedOut => match locale {
            Locale::Ja => "サインインしていません。",
            Locale::En => "You are not signed in any more.",
        },
        ConsoleReadOnlyNote => match locale {
            Locale::Ja => "このトークンのロールでは閲覧だけができ、変更はできません。",
            Locale::En => "The role of your token can look, but not change anything.",
        },
        TenantSectionSummary => match locale {
            Locale::Ja => "基本情報",
            Locale::En => "Summary",
        },
        ColChangedUtc => match locale {
            Locale::Ja => "更新日時 (UTC)",
            Locale::En => "Changed (UTC)",
        },
        TenantHomeUsersLabel => match locale {
            Locale::Ja => "このテナントをホームとするユーザー数",
            Locale::En => "Users whose home is this tenant",
        },
        TenantUsersCanStillSignIn => match locale {
            Locale::Ja => "このテナントのユーザーは、引き続きサインインできます。",
            Locale::En => "Users of this tenant can still sign in.",
        },
        SubscriptionPlanLabel => match locale {
            Locale::Ja => "プラン",
            Locale::En => "Plan",
        },
        SubscriptionPhaseLabel => match locale {
            Locale::Ja => "契約段階",
            Locale::En => "Phase",
        },
        SubscriptionStartedLabel => match locale {
            Locale::Ja => "開始日時 (UTC)",
            Locale::En => "Started (UTC)",
        },
        SubscriptionPeriodEndLabel => match locale {
            Locale::Ja => "現在の期間の終了 (UTC)",
            Locale::En => "Current period ends (UTC)",
        },
        SubscriptionTrialEndLabel => match locale {
            Locale::Ja => "試用の終了 (UTC)",
            Locale::En => "Trial ends (UTC)",
        },
        SubscriptionOnlyLimitsNote => match locale {
            Locale::Ja => "効力があるのは、プランの組織数とグループ数の上限だけです。ほかの項目は記録されるだけです。",
            Locale::En => "Only the plan's limits on organizations and groups have an effect. The rest is only recorded.",
        },
        SubscriptionStatusChangeLink => match locale {
            Locale::Ja => "サブスクリプションの状態を変更",
            Locale::En => "Change subscription status",
        },
        TenantNoSubscription => match locale {
            Locale::Ja => "サブスクリプションはありません。プランの上限は適用されません。",
            Locale::En => "No subscription. No plan limits apply.",
        },
        TenantGroupsHeading => match locale {
            Locale::Ja => "テナント直下のグループ",
            Locale::En => "Groups directly under the tenant",
        },
        TenantNoOrganizations => match locale {
            Locale::Ja => "このテナントに組織はありません。",
            Locale::En => "This tenant has no organizations.",
        },
        TenantNoGroups => match locale {
            Locale::Ja => "テナント直下のグループはありません。",
            Locale::En => "No groups directly under this tenant.",
        },
        TenantNoMembers => match locale {
            Locale::Ja => "メンバーとして登録されたユーザーはいません。",
            Locale::En => "Nobody is listed as a member.",
        },
        TenantMembersNote => match locale {
            Locale::Ja => "ホームがこのテナントのユーザーは、この一覧になくてもテナントに属します。人数は基本情報にあります。",
            Locale::En => "Users whose home is this tenant belong to it without being listed here. Their number is in the summary.",
        },
        ColMemberSinceUtc => match locale {
            Locale::Ja => "登録日時 (UTC)",
            Locale::En => "Member since (UTC)",
        },
        MemberRemoveLink => match locale {
            Locale::Ja => "外す",
            Locale::En => "Remove",
        },
        NewOrganizationLink => match locale {
            Locale::Ja => "組織を作成",
            Locale::En => "New organization",
        },
        NewGroupLink => match locale {
            Locale::Ja => "グループを作成",
            Locale::En => "New group",
        },
        SubscriptionPhaseTrial => match locale {
            Locale::Ja => "試用",
            Locale::En => "Trial",
        },
        SubscriptionPhasePaid => match locale {
            Locale::Ja => "有料",
            Locale::En => "Paid",
        },
        SubscriptionPhaseGrace => match locale {
            Locale::Ja => "猶予期間",
            Locale::En => "Grace period",
        },
        SubscriptionStatusPastDue => match locale {
            Locale::Ja => "支払い遅延",
            Locale::En => "Past due",
        },
        MembershipRoleOwner => match locale {
            Locale::Ja => "所有者",
            Locale::En => "Owner",
        },
        MembershipRoleAdmin => match locale {
            Locale::Ja => "管理者",
            Locale::En => "Admin",
        },
        MembershipRoleMember => match locale {
            Locale::Ja => "一般メンバー",
            Locale::En => "Member",
        },

        _ => return None,
    })
}
