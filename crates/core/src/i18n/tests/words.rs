//! RFC 189 §3.8: each status and role has a word of its own, in both
//! languages. That every variant has one is the compiler's part: the mappings
//! have no `_` arm.

use std::collections::HashSet;
use std::fmt::Debug;

use super::super::*;
use crate::billing::types::{SubscriptionLifecycle as Phase, SubscriptionStatus};
use crate::tenancy::types::{OrganizationRole, OrganizationStatus, TenantMembershipRole, TenantStatus};

fn each_its_own_word<T: Copy + Debug>(values: &[T], key: fn(T) -> MessageKey) {
    for locale in [Locale::Ja, Locale::En] {
        let mut seen = HashSet::new();
        for &value in values {
            let word = lookup(key(value), locale);
            assert!(!word.is_empty(), "{value:?} in {locale:?}");
            assert!(seen.insert(word), "{value:?} in {locale:?} shares {word:?}");
        }
    }
}

#[test]
fn every_status_and_role_has_a_word_of_its_own() {
    use TenantStatus as T;
    each_its_own_word(&[T::Pending, T::Active, T::Suspended, T::Deleted], tenant_status_key);
    use OrganizationStatus as O;
    each_its_own_word(&[O::Active, O::Suspended, O::Deleted], organization_status_key);
    each_its_own_word(&[Phase::Trial, Phase::Paid, Phase::Grace], subscription_lifecycle_key);
    use SubscriptionStatus as S;
    each_its_own_word(&[S::Active, S::PastDue, S::Cancelled, S::Expired], subscription_status_key);
    use TenantMembershipRole as M;
    each_its_own_word(&[M::Owner, M::Admin, M::Member], tenant_membership_role_key);
    use OrganizationRole as R;
    each_its_own_word(&[R::Admin, R::Member], organization_role_key);
}

#[test]
fn the_words_are_the_approved_ones() {
    let en = |key| lookup(key, Locale::En);
    assert_eq!(en(subscription_status_key(SubscriptionStatus::PastDue)), "Past due");
    assert_eq!(en(subscription_lifecycle_key(Phase::Grace)), "Grace period");
    assert_eq!(en(tenant_membership_role_key(TenantMembershipRole::Owner)), "Owner");
    assert_eq!(en(organization_status_key(OrganizationStatus::Deleted)), "Deleted");
}
