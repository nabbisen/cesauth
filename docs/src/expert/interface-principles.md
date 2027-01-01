# Interface principles

How pages, messages and APIs of cesauth should be. These rules come from the
owner and from the original design. The column **Today** says honestly how far
the code is.

## The two aims

1. **A clean, safe, robust design.** The simplest thing that is right.
2. **Nobody is confused or misled.** Neither a user of a page nor a developer
   calling an API. A page must never say that something happened when it did
   not, or show a failed read as "none".

## Less is more

Most people see a page for the first time. Everything on it that they do not
need is noise to them.

- **One page, one task.** It answers one question, such as "Is my account
  safe?" or "Who has access?".
- **First the summary, then the usual action, then details.** Ids and other
  technical data come last.
- **Details for experienced users are extra**, for example behind a link or a
  section that opens. They never stand in the way of the simple view.
- **The safest way is the most visible.** A passkey comes before a mailed
  code.
- **Dangerous actions look dangerous.** They are kept apart from the daily
  ones, and say before the button is pressed what changes, for whom, and
  whether it can be undone.
- **Say where you are.** An admin page shows the tenant, organization or group
  it acts on. Giving a role shows to whom and where it applies.

## Accessibility

The target is WCAG 2, level AA, from the first version of a page.

| Rule | Today |
|---|---|
| Every control can be reached and used by keyboard, in the order of the page, with a visible focus | Tested in a browser for `/` and `/login` only |
| No serious or critical finding of the axe checker for WCAG 2 A and AA | Tested for `/` and `/login` only |
| Every field has a label; a hint or error belonging to a field is linked to it | Most errors are announced (`role="alert"`) but not linked to their field |
| After an error the focus moves to the first wrong field | Not done |
| One `<h1>`, no skipped heading levels, landmarks such as `<main>` and `<nav>` | Not checked for all pages |
| Colour is never the only sign of a state; contrast is at least 4.5:1, or 3:1 for large text | Colours were corrected in 0.92.6; text sizes and control heights are open (RFC 176) |
| Nothing essential moves or plays by itself | Not checked for all pages |
| A page on a 375-pixel screen does not scroll sideways | Tested for `/` and `/login` only |
| The language of the page is announced correctly | Not for `/login`, `/me/security` and the tenant area ([Languages](./i18n.md)) |

## Without JavaScript

Whoever cannot sign in cannot do anything else. Therefore signing in, entering
a code, accepting an invitation and error pages must work without JavaScript.
The [View rendering policy](./view-rendering-policy.md) has the full rule.

**Today `/` and `/login` need JavaScript.** The later
steps of signing in do not.

## Errors

- **A form answers with a page, an API with JSON**, never the other way round.
- **If trying again can help**, show the form again with the message next to
  it. If not, show a page that says what to do instead.
- **Plain words.** No internal names such as "KV" or "challenge", no stack
  traces, and nothing that helps an attacker; see
  [Error messages](./generic-error-policy.md).
- **Do not send people the wrong way.** "You may not do this" and "Please sign
  in again" are different messages, and so are "There are none" and "This
  could not be read".

Several admin forms still answer with plain text, and API errors have a code
but no explanation. See [Requirements](./requirements.md#interfaces).

## APIs

- The same thing has the same name everywhere.
- A change to what callers must send is a decision, and is announced in the
  changelog.
- A limit that is stored but not enforced is worse than none, because callers
  rely on it. Enforce it, or say in
  [Known limitations](../known-limitations.md) that it has no effect.
