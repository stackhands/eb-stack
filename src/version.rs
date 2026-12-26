//! Simple version comparison for EasyBuild-style versions (X.Y.Z or year.Z).
//!
//! This targets EasyBuild-style version strings, not full PEP 440 / semver.
//! A version decomposes into an ordered run of tokens: maximal digit runs
//! parse as Num, maximal alphabetic runs parse as Alpha (case-folded to
//! lowercase), and any other character (dot, hyphen, underscore, ...) is a
//! separator that is dropped. Example: 1.0rc1 tokenizes to Num(1), Num(0),
//! Alpha(rc), Num(1); 2025a tokenizes to Num(2025), Alpha(a).
//!
//! A leading D[D]MonYYYY date, as in a release named by its date, tokenizes
//! as year, month, and day: 29Aug2024 is Num(2024), Num(8), Num(29), and
//! sorts before 22Jul2025. An `update` right after the date is dropped and
//! its number kept, so the stable update 22Jul2025_update4 sorts after
//! 22Jul2025.
//!
//! Comparison walks both token sequences position by position, and a
//! missing token reads as Num(0). Two Num tokens compare numerically; two
//! Alpha tokens compare lexicographically (so 2025a is before 2025b). An
//! Alpha sorts before any Num, so a pre-release suffix (rc, alpha, beta, or
//! a bare trailing letter) sorts before both the side with nothing more
//! (1.0rc1 < 1.0) and a further number (1.0rc1 < 1.0.1). Reading a missing
//! token as Num(0) everywhere makes the order total, which a sort needs:
//! 1.a < 1 == 1.0 and 1.a < 1.0 agree.

use std::cmp::Ordering;

/// One tokenized piece of a version string: a numeric run or an
/// alphabetic run (lowercased). Separator characters are dropped during
/// tokenization and never produce a `Part`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// A run of digits, compared numerically.
    Num(u64),
    /// A run of letters, lowercased and compared lexically.
    Alpha(String),
}

/// Tokenize a version string into an ordered run of numeric and
/// alphabetic parts, dropping separator characters. See the module docs
/// for the exact tokenization and comparison rules.
pub fn parse_version_parts(v: &str) -> Vec<Part> {
    let Some((date, rest)) = leading_date(v) else {
        return tokenize(v);
    };
    let mut parts = date.map(Part::Num).to_vec();
    let mut rest = tokenize(rest);
    if let [Part::Alpha(word), Part::Num(_), ..] = rest.as_slice() {
        if word == "update" {
            rest.remove(0);
        }
    }
    parts.extend(rest);
    parts
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

/// `[year, month, day]` of a leading `D[D]MonYYYY` date, and what follows it.
fn leading_date(v: &str) -> Option<([u64; 3], &str)> {
    let day_len = v.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=2).contains(&day_len) {
        return None;
    }
    let (day, rest) = v.split_at(day_len);
    let day: u64 = day.parse().ok()?;
    let month = rest.get(..3)?;
    let month = MONTHS
        .iter()
        .position(|name| name.eq_ignore_ascii_case(month))?;
    let rest = &rest[3..];
    if rest.bytes().take_while(u8::is_ascii_digit).count() != 4 || !(1..=31).contains(&day) {
        return None;
    }
    let (year, rest) = rest.split_at(4);
    Some(([year.parse().ok()?, month as u64 + 1, day], rest))
}

/// Numbers and letter runs in `v`.
///
/// A digit run that does not fit in `u64` is `u64::MAX`.
fn tokenize(v: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut chars = v.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_digit() {
                    s.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            parts.push(Part::Num(s.parse::<u64>().unwrap_or(u64::MAX)));
        } else if c.is_alphabetic() {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_alphabetic() {
                    s.push(c.to_ascii_lowercase());
                    chars.next();
                } else {
                    break;
                }
            }
            parts.push(Part::Alpha(s));
        } else {
            chars.next();
        }
    }
    parts
}

/// Order two version strings by their tokenized parts, digits before letters.
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let pa = parse_version_parts(a);
    let pb = parse_version_parts(b);
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let x = pa.get(i);
        let y = pb.get(i);
        const ZERO: Part = Part::Num(0);
        let o = match (x.unwrap_or(&ZERO), y.unwrap_or(&ZERO)) {
            (Part::Num(x), Part::Num(y)) => x.cmp(y),
            (Part::Alpha(x), Part::Alpha(y)) => x.cmp(y),
            (Part::Alpha(_), Part::Num(_)) => Ordering::Less,
            (Part::Num(_), Part::Alpha(_)) => Ordering::Greater,
        };
        match o {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

/// One comparison in a requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequirementOp {
    /// `==X` or a bare `X`.
    Exact,
    /// `!=X`.
    NotEqual,
    /// `>=X`.
    AtLeast,
    /// `>X`.
    Above,
    /// `<=X`.
    AtMost,
    /// `<X`.
    Below,
    /// `~=X`, PEP 440 compatible release.
    Compatible,
    /// `^X`, Cargo caret.
    Caret,
    /// `~X`, Cargo tilde.
    Tilde,
}

impl RequirementOp {
    /// Whether this operator puts a floor under the version.
    ///
    /// The emitted-extension path needs a concrete version, and for every
    /// operator that bounds from below the floor is the version named.
    fn is_lower_bound(self) -> bool {
        matches!(
            self,
            Self::Exact
                | Self::AtLeast
                | Self::Above
                | Self::Compatible
                | Self::Caret
                | Self::Tilde
        )
    }
}

/// One parsed clause: an operator and the version it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementClause {
    /// The comparison.
    pub op: RequirementOp,
    /// The version on the right-hand side.
    pub version: String,
}

/// A parsed requirement: a conjunction of clauses.
///
/// This is the single interpretation of a constraint string. The solver asks
/// it what a candidate satisfies and the emitter asks it for a version, so the
/// two cannot drift apart the way two hand-rolled readers of the same syntax
/// did.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Requirement {
    /// Every clause, all of which must hold.
    pub clauses: Vec<RequirementClause>,
}

/// A clause no operator in the language covers.
///
/// Returned rather than silently answering "matches nothing", which is what an
/// unknown operator used to do: it fell through to a bare-exact comparison
/// against a string starting with punctuation, so the version set came back
/// empty and the dependency looked unsatisfiable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedRequirement {
    /// The clause that could not be parsed.
    pub clause: String,
    /// Why, in one line.
    pub reason: String,
}

impl std::fmt::Display for UnsupportedRequirement {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.clause, self.reason)
    }
}

impl std::error::Error for UnsupportedRequirement {}

/// Parse a requirement, or say which clause is not expressible.
pub fn parse_requirement(req: &str) -> Result<Requirement, UnsupportedRequirement> {
    let mut clauses = Vec::new();
    for clause in req.split(',').map(str::trim).filter(|c| !c.is_empty()) {
        clauses.push(parse_clause(clause)?);
    }
    Ok(Requirement { clauses })
}

fn parse_clause(clause: &str) -> Result<RequirementClause, UnsupportedRequirement> {
    // Two-character operators first, so `~=` is never read as `~`.
    for (prefix, op) in [
        ("~=", RequirementOp::Compatible),
        ("!=", RequirementOp::NotEqual),
        ("==", RequirementOp::Exact),
        (">=", RequirementOp::AtLeast),
        ("<=", RequirementOp::AtMost),
        ("^", RequirementOp::Caret),
        ("~", RequirementOp::Tilde),
        (">", RequirementOp::Above),
        ("<", RequirementOp::Below),
    ] {
        if let Some(rest) = clause.strip_prefix(prefix) {
            let version = rest.trim().to_string();
            if version.is_empty() {
                return Err(UnsupportedRequirement {
                    clause: clause.to_string(),
                    reason: format!("{prefix} without a version"),
                });
            }
            return Ok(RequirementClause { op, version });
        }
    }
    if clause.starts_with(|character: char| character.is_ascii_digit()) {
        return Ok(RequirementClause {
            op: RequirementOp::Exact,
            version: clause.to_string(),
        });
    }
    Err(UnsupportedRequirement {
        clause: clause.to_string(),
        reason: "no operator this language covers, and not a bare version".into(),
    })
}

impl Requirement {
    /// Whether a version satisfies every clause.
    pub fn matches(&self, version: &str) -> bool {
        self.clauses
            .iter()
            .all(|clause| clause_matches(version, clause))
    }

    /// The exact version this requirement names, when it names one. A
    /// series pin like `==1.2.*` names none.
    pub fn exact(&self) -> Option<&str> {
        self.clauses
            .iter()
            .find(|clause| {
                clause.op == RequirementOp::Exact && series_star_prefix(&clause.version).is_none()
            })
            .map(|clause| clause.version.as_str())
    }

    /// The lowest version this requirement admits, when it has a floor.
    ///
    /// An extension entry needs one concrete version, and for a lower-bounded
    /// requirement the floor is the honest choice: it is the version the
    /// foreign metadata actually named.
    pub fn lower_bound(&self) -> Option<&str> {
        self.exact().or_else(|| {
            self.clauses
                .iter()
                .find(|clause| clause.op.is_lower_bound())
                .map(clause_bound_version)
        })
    }
}

/// Trailing `.*` on a pin names a release series, not the prefix itself.
///
/// `parse_version_parts` drops `*` as a separator, so `1.2.*` would otherwise
/// tokenize as `[1, 2]` and `==1.2.*` would mean Exact `1.2`.
fn series_star_prefix(version: &str) -> Option<&str> {
    let mut prefix = version;
    let mut stripped = false;
    while let Some(rest) = prefix.strip_suffix(".*") {
        prefix = rest;
        stripped = true;
    }
    if stripped && prefix.chars().any(|character| character.is_ascii_digit()) {
        Some(prefix)
    } else {
        None
    }
}

fn clause_bound_version(clause: &RequirementClause) -> &str {
    series_star_prefix(&clause.version).unwrap_or(clause.version.as_str())
}

/// `1.2.*` is the series at or above the prefix and below the next series
/// ceiling, not equality with the prefix `1.2`.
fn matches_release_series(version: &str, prefix: &str) -> bool {
    if cmp_version(version, prefix) == Ordering::Less {
        return false;
    }
    let components = numeric_components(prefix);
    if components.is_empty() {
        return false;
    }
    below_next_series(version, &components, components.len() - 1)
}

fn clause_matches(version: &str, clause: &RequirementClause) -> bool {
    let right = clause.version.as_str();
    match clause.op {
        RequirementOp::Exact => match series_star_prefix(right) {
            Some(prefix) => matches_release_series(version, prefix),
            None => cmp_version(version, right) == Ordering::Equal,
        },
        RequirementOp::NotEqual => match series_star_prefix(right) {
            Some(prefix) => !matches_release_series(version, prefix),
            None => cmp_version(version, right) != Ordering::Equal,
        },
        RequirementOp::AtLeast => matches!(
            cmp_version(version, right),
            Ordering::Equal | Ordering::Greater
        ),
        RequirementOp::Above => cmp_version(version, right) == Ordering::Greater,
        RequirementOp::AtMost => matches!(
            cmp_version(version, right),
            Ordering::Equal | Ordering::Less
        ),
        RequirementOp::Below => cmp_version(version, right) == Ordering::Less,
        RequirementOp::Compatible => matches_compatible_release(version, right),
        RequirementOp::Caret => matches_caret(version, right),
        RequirementOp::Tilde => matches_tilde(version, right),
    }
}

/// Whether `req` names versions exactly (`==X`, a bare `X`, or a conjunction
/// of those) rather than a range. A module spelling such as
/// `5.0.3-GCC-13.3.0` may answer an exact pin; against a range it compares
/// as a pre-release of its version, and `<5` would admit a 5.0.0 build.
pub fn requirement_is_exact(req: &str) -> bool {
    parse_requirement(req).is_ok_and(|requirement| {
        !requirement.clauses.is_empty()
            && requirement
                .clauses
                .iter()
                .all(|clause| clause.op == RequirementOp::Exact)
    })
}

/// Version requirements accept exact equality, ordered comparisons, bare exact
/// versions, and comma-separated conjunctions of those clauses.
///
/// A compound requirement matches only if **every** non-empty clause matches.
pub fn matches_req(version: &str, req: &str) -> bool {
    // A clause the language cannot express excludes nothing rather than
    // everything. Ingestion turns the same parse failure into a visible
    // residual, so the constraint is reported rather than quietly enforced as
    // an empty version set.
    match parse_requirement(req) {
        Ok(requirement) => requirement.matches(version),
        Err(_) => true,
    }
}

/// Numeric components of a version, stopping at the first non-numeric run.
///
/// `1.2.3rc1` yields `[1, 2, 3]`, which is what the range operators below need:
/// they bound a release series, and a pre-release suffix does not move the
/// bound. A digit run that does not fit in `u64` is `u64::MAX`, the same
/// number `tokenize` keeps, so a series bound still sees that component.
fn numeric_components(version: &str) -> Vec<u64> {
    let mut components = Vec::new();
    for field in version.split('.') {
        let digits: String = field.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            break;
        }
        components.push(digits.parse::<u64>().unwrap_or(u64::MAX));
    }
    components
}

/// Whether `version` is in the series strictly below `ceiling`.
///
/// `cmp_version` treats a pre-release of the ceiling as Less (`1.3.0rc1` <
/// `1.3`). That is the right order, but a series bound excludes the next
/// series entirely, including its pre-releases.
fn below_series_ceiling(version: &str, ceiling: &str) -> bool {
    if cmp_version(version, ceiling) != Ordering::Less {
        return false;
    }
    let version_nums = numeric_components(version);
    let ceiling_nums = numeric_components(ceiling);
    let n = version_nums.len().max(ceiling_nums.len());
    for i in 0..n {
        let left = version_nums.get(i).copied().unwrap_or(0);
        let right = ceiling_nums.get(i).copied().unwrap_or(0);
        match left.cmp(&right) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => {}
        }
    }
    false
}

/// Upper bound of a release series, as `[components…]` with `index` bumped and
/// everything after it dropped.
///
/// `None` when that component is `u64::MAX`: this width has no successor,
/// and adding one would overflow.
fn series_ceiling(components: &[u64], index: usize) -> Option<String> {
    let mut bound = components[..=index].to_vec();
    bound[index] = bound[index].checked_add(1)?;
    Some(
        bound
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Whether `version` sits strictly below the successor of `components[index]`.
///
/// A component of `u64::MAX` has no successor. The series is then every
/// version whose components before `index` are not past `components`.
/// When an earlier component has a successor, the version also stays below
/// the successor of the nearest such component. Callers have already
/// rejected a version below the floor.
fn below_next_series(version: &str, components: &[u64], index: usize) -> bool {
    let Some(ceiling) = series_ceiling(components, index) else {
        let earlier = (0..index)
            .rev()
            .find_map(|at| series_ceiling(components, at));
        if let Some(bound) = earlier {
            if !below_series_ceiling(version, &bound) {
                return false;
            }
        }
        let nums = numeric_components(version);
        for (at, component) in components.iter().enumerate().take(index) {
            match nums.get(at).copied().unwrap_or(0).cmp(component) {
                Ordering::Less => return true,
                Ordering::Greater => return false,
                Ordering::Equal => {}
            }
        }
        return true;
    };
    below_series_ceiling(version, &ceiling)
}

/// `~=X.Y.Z` is `>=X.Y.Z, <X.(Y+1)`; `~=X.Y` is `>=X.Y, <(X+1)`.
fn matches_compatible_release(version: &str, floor: &str) -> bool {
    if cmp_version(version, floor) == Ordering::Less {
        return false;
    }
    let components = numeric_components(floor);
    if components.len() < 2 {
        // `~=X` is not a valid compatible release, so only the floor applies.
        return true;
    }
    below_next_series(version, &components, components.len() - 2)
}

/// `^X.Y.Z` allows anything up to the next change of the left-most non-zero
/// component: `^1.2.3` is `<2`, `^0.2.3` is `<0.3`, `^0.0.3` is `<0.0.4`.
fn matches_caret(version: &str, floor: &str) -> bool {
    if cmp_version(version, floor) == Ordering::Less {
        return false;
    }
    let components = numeric_components(floor);
    if components.is_empty() {
        return true;
    }
    let significant = components
        .iter()
        .position(|component| *component != 0)
        .unwrap_or(components.len() - 1);
    below_next_series(version, &components, significant)
}

/// `~X.Y.Z` and `~X.Y` allow patch-level changes, `~X` minor-level ones.
fn matches_tilde(version: &str, floor: &str) -> bool {
    if cmp_version(version, floor) == Ordering::Less {
        return false;
    }
    let components = numeric_components(floor);
    if components.is_empty() {
        return true;
    }
    let index = if components.len() >= 2 { 1 } else { 0 };
    below_next_series(version, &components, index)
}

#[cfg(test)]
mod ecosystem_operator_tests {
    use super::*;

    #[test]
    fn exclusion_excludes_only_the_named_version() {
        assert!(matches_req("1.3.0", "!=1.2.0"));
        assert!(!matches_req("1.2.0", "!=1.2.0"));
        // The form that made every PyPI dependency carrying one unsatisfiable.
        assert!(matches_req("2.1.3", ">=1.0,!=2.0.0"));
        assert!(!matches_req("2.0.0", ">=1.0,!=2.0.0"));
    }

    #[test]
    fn compatible_release_bounds_the_series() {
        assert!(matches_req("1.2.5", "~=1.2.0"));
        assert!(!matches_req("1.3.0", "~=1.2.0"));
        assert!(!matches_req("1.1.9", "~=1.2.0"));
        assert!(matches_req("1.9.0", "~=1.2"));
        assert!(!matches_req("2.0.0", "~=1.2"));
    }

    #[test]
    fn caret_stops_at_the_leftmost_nonzero_component() {
        assert!(matches_req("1.5.0", "^1.2.0"));
        assert!(!matches_req("2.0.0", "^1.2.0"));
        assert!(matches_req("0.2.9", "^0.2.3"));
        assert!(!matches_req("0.3.0", "^0.2.3"));
        assert!(matches_req("0.0.3", "^0.0.3"));
        assert!(!matches_req("0.0.4", "^0.0.3"));
    }

    #[test]
    fn tilde_allows_the_last_named_component_to_move() {
        assert!(matches_req("1.2.9", "~1.2.3"));
        assert!(!matches_req("1.3.0", "~1.2.3"));
        assert!(matches_req("1.2.9", "~1.2"));
        assert!(!matches_req("1.3.0", "~1.2"));
        assert!(matches_req("1.9.0", "~1"));
        assert!(!matches_req("2.0.0", "~1"));
    }

    #[test]
    fn a_prerelease_suffix_does_not_move_the_bound() {
        assert!(matches_req("1.2.3rc1", "^1.2.0"));
        assert!(matches_req("1.2.3", "~=1.2.0"));
    }

    #[test]
    fn a_prerelease_of_the_next_series_is_outside_the_bound() {
        // `cmp_version` orders `1.3.0rc1` before `1.3`. A series ceiling of
        // `1.3` still excludes that pre-release: it is the next series, not
        // a member of `1.2`.
        assert!(!matches_req("1.3.0rc1", "~=1.2.0"));
        assert!(!matches_req("2.0.0rc1", "^1.2.0"));
        assert!(!matches_req("1.3.0rc1", "~1.2.3"));
        assert!(matches_req("1.3.0rc1", "^1.2.0"));
        assert!(matches_req("1.2.9rc1", "~=1.2.0"));
        assert!(matches_req("1.2.9rc1", "^1.2.0"));
        assert!(matches_req("1.2.9rc1", "~1.2.3"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gromacs_versions_order() {
        assert_eq!(cmp_version("2024.1", "2024.4"), Ordering::Less);
        assert_eq!(cmp_version("2025.0", "2024.4"), Ordering::Greater);
        assert_eq!(cmp_version("4.1.6", "4.1.5"), Ordering::Greater);
    }

    #[test]
    fn req_ops() {
        assert!(matches_req("4.1.6", ">=4.1.6"));
        assert!(!matches_req("4.1.5", ">=4.1.6"));
        assert!(matches_req("0.3.24", "==0.3.24"));
        assert!(!matches_req("0.3.27", "==0.3.24"));
        // bare exact still exact
        assert!(matches_req("1.2.3", "1.2.3"));
        assert!(!matches_req("1.2.4", "1.2.3"));
    }

    #[test]
    fn compound_and_ranges() {
        // Classic half-open minor range.
        let req = ">=4.1.0,<4.2.0";
        assert!(matches_req("4.1.0", req));
        assert!(matches_req("4.1.5", req));
        assert!(matches_req("4.1.99", req));
        assert!(!matches_req("4.0.9", req), "below lower bound");
        assert!(!matches_req("4.2.0", req), "at exclusive upper bound");
        assert!(!matches_req("5.0.0", req), "above upper bound");
        // Whitespace around commas is fine.
        assert!(matches_req("4.1.6", ">=4.1.0, <4.2.0"));
        // Three clauses AND: every clause must hold.
        assert!(matches_req("2.0", ">=1.0,<=3.0,==2.0"));
        assert!(!matches_req("2.1", ">=1.0,<=3.0,==2.0"));
        // Single-op path unchanged when no comma.
        assert!(matches_req("4.1.6", ">=4.1.6"));
        assert!(!matches_req("4.1.5", ">=4.1.6"));
    }

    #[test]
    fn alpha_suffix_breaks_numeric_tie() {
        // A trailing alpha letter after an equal numeric prefix breaks
        // the tie alphabetically instead of comparing equal.
        assert_eq!(cmp_version("2025a", "2025b"), Ordering::Less);
        assert_eq!(cmp_version("2025b", "2025a"), Ordering::Greater);
        assert_ne!(cmp_version("2025a", "2025b"), Ordering::Equal);
    }

    #[test]
    fn pre_release_sorts_before_final_release() {
        // `rc`, `alpha`, `beta` markers sort before the final release.
        assert_eq!(cmp_version("1.0rc1", "1.0"), Ordering::Less);
        assert_eq!(cmp_version("1.0", "1.0rc1"), Ordering::Greater);
        assert_eq!(cmp_version("2.3.0alpha1", "2.3.0"), Ordering::Less);
        assert_eq!(cmp_version("2.3.0beta2", "2.3.0"), Ordering::Less);
    }

    #[test]
    fn bare_trailing_letter_is_pre_release_of_full_release() {
        // A bare trailing letter after a complete numeric release is
        // treated the same as an explicit pre-release marker: it sorts
        // before the corresponding final release.
        assert_eq!(cmp_version("1.2.3a", "1.2.3"), Ordering::Less);
        assert_eq!(cmp_version("1.2.3", "1.2.3a"), Ordering::Greater);
    }

    #[test]
    fn the_order_is_total_so_a_sort_accepts_it() {
        let mut versions = vec![
            "1.a",
            "1",
            "1.0",
            "1.0.1",
            "1.0rc1",
            "4.0.2",
            "4.0.2-1",
            "2025a",
            "2025.1",
            "0.9.0.4",
            "v3",
            "3.6b",
            "3.6",
            "1.0.0",
            "20260522",
            "29Aug2024",
            "22Jul2025_update4",
        ];
        for a in &versions {
            for b in &versions {
                for c in &versions {
                    if cmp_version(a, b) != Ordering::Greater
                        && cmp_version(b, c) != Ordering::Greater
                    {
                        assert_ne!(cmp_version(a, c), Ordering::Greater, "{a} {b} {c}");
                    }
                }
            }
        }
        versions.sort_by(|a, b| cmp_version(a, b));
        assert_eq!(cmp_version("1.a", "1.0"), Ordering::Less);
        assert_eq!(cmp_version("1.0rc1", "1.0.1"), Ordering::Less);
    }

    #[test]
    fn numeric_padding_still_applies_without_alpha() {
        // Pure numeric extensions keep the original zero-padding
        // behaviour: a longer numeric tail is only greater if it is
        // nonzero.
        assert_eq!(cmp_version("1.2.3", "1.2"), Ordering::Greater);
        assert_eq!(cmp_version("1.2.0", "1.2"), Ordering::Equal);
    }

    #[test]
    fn date_versions_order_by_release_date_then_update() {
        let mut lammps = [
            "22Jul2025_update4",
            "29Aug2024",
            "2Aug2023_update2",
            "22Jul2025",
            "28Oct2024",
            "23Jun2022",
            "29Aug2024_update2",
        ];
        lammps.sort_by(|a, b| cmp_version(a, b));
        assert_eq!(
            lammps,
            [
                "23Jun2022",
                "2Aug2023_update2",
                "29Aug2024",
                "29Aug2024_update2",
                "28Oct2024",
                "22Jul2025",
                "22Jul2025_update4",
            ]
        );
        assert_eq!(cmp_version("22jul2025", "22Jul2025"), Ordering::Equal);
        assert!(matches_req("22Jul2025_update4", ">=29Aug2024"));
        assert!(!matches_req("29Aug2024", ">=22Jul2025"));
        assert_eq!(
            parse_version_parts("2Aug2023_update2"),
            [Part::Num(2023), Part::Num(8), Part::Num(2), Part::Num(2)]
        );
        assert_eq!(
            parse_version_parts("2July2025"),
            [Part::Num(2), Part::Alpha("july".into()), Part::Num(2025)]
        );
    }

    #[test]
    fn a_digit_run_past_u64_stays_a_number() {
        let wide = "99999999999999999999";
        assert_eq!(parse_version_parts(wide), [Part::Num(u64::MAX)]);
        assert_eq!(
            parse_version_parts("1.18446744073709551616.2"),
            [Part::Num(1), Part::Num(u64::MAX), Part::Num(2)]
        );
        assert_eq!(cmp_version(wide, "0"), Ordering::Greater);
        assert_eq!(cmp_version("1.2", &format!("1.{wide}")), Ordering::Less);
    }

    #[test]
    fn a_u64_max_component_has_a_series_ceiling() {
        let max = u64::MAX.to_string();
        assert!(matches_req(&max, &format!("^{max}")));
        assert!(matches_req(&format!("1.{max}"), &format!("~1.{max}")));
        assert!(!matches_req("2.0.0", &format!("~1.{max}")));
        assert!(matches_req(&format!("{max}.5"), &format!("~={max}.0")));
        assert!(!matches_req("0.1.0", &format!("^{max}")));
        assert!(matches_req(&max, &format!("=={max}.*")));
        assert!(matches_req(&format!("{max}.1"), &format!("=={max}.*")));
        assert!(!matches_req("1", &format!("=={max}.*")));
    }

    #[test]
    fn a_digit_run_past_u64_keeps_the_same_series_as_u64_max() {
        let wide = "99999999999999999999";
        let max = u64::MAX.to_string();
        assert_eq!(
            parse_version_parts(&format!("1.2.{wide}")),
            parse_version_parts(&format!("1.2.{max}"))
        );
        assert!(!matches_req("1.3.0", &format!("~=1.2.{wide}")));
        assert!(!matches_req("1.3.0", &format!("~=1.2.{max}")));
        assert!(matches_req(wide, &format!("=={wide}.*")));
        assert!(matches_req(&format!("{wide}.1"), &format!("=={wide}.*")));
        assert!(matches_req(&max, &format!("=={wide}.*")));
        assert!(matches_req(&format!("0.0.{wide}"), &format!("^0.0.{wide}")));
        assert!(matches_req(&format!("0.0.{max}"), &format!("^0.0.{max}")));
        assert!(!matches_req("0.1.0", &format!("^0.0.{wide}")));
        assert!(!matches_req("0.1.0", &format!("^0.0.{max}")));
        assert!(!matches_req("2.0.0", &format!("~1.{wide}")));
        assert!(!matches_req("2.0.0", &format!("~1.{max}")));
        assert!(!matches_req(&format!("1.{wide}"), "==1.2.*"));
        assert!(!matches_req(&format!("1.{max}"), "==1.2.*"));
    }

    #[test]
    fn a_series_at_u64_max_stays_open_above_the_floor() {
        let wide = "99999999999999999999";
        let max = u64::MAX.to_string();
        assert!(matches_req(&format!("{max}.1"), &format!("^{max}")));
        assert!(matches_req(&format!("{wide}.1"), &format!("^{wide}")));
        assert!(matches_req(&format!("{max}.1"), &format!("^{wide}")));
        assert!(matches_req(&format!("{wide}.1"), &format!("~{max}")));
        assert!(matches_req(&format!("{max}.1"), &format!("~{wide}")));
        assert!(matches_req(&format!("1.{max}.1"), &format!("~1.{max}")));
        assert!(matches_req(&format!("1.{wide}.1"), &format!("~1.{wide}")));
        assert!(matches_req(&format!("{max}.9"), &format!("~={max}.0")));
        assert!(matches_req(&format!("{wide}.9"), &format!("~={wide}.0")));
        assert!(matches_req(&format!("{max}.9"), &format!("=={wide}.*")));
        assert!(matches_req(&format!("{wide}.9"), &format!("=={max}.*")));
        assert!(matches_req(
            &format!("1.{max}.2.1"),
            &format!("==1.{wide}.2.*")
        ));
        assert!(!matches_req(
            &format!("1.{max}.3"),
            &format!("==1.{wide}.2.*")
        ));
        assert!(!matches_req(
            &format!("1.{wide}.3"),
            &format!("==1.{max}.2.*")
        ));
        assert!(!matches_req("1.0.0", &format!("^{max}")));
        assert!(!matches_req("1.0.0", &format!("~0.{max}")));
        assert!(matches_req(&format!("0.{max}.1"), &format!("~0.{max}")));
        assert!(matches_req(&format!("0.{wide}.1"), &format!("^0.{wide}")));
        assert!(!matches_req("1.0.0", &format!("^0.{max}")));
    }

    #[test]
    fn an_open_series_rejects_a_date_the_finite_ceiling_rejects() {
        let max = u64::MAX.to_string();
        assert!(!matches_req("3Aug2024", "~3.5"));
        assert!(!matches_req("3Aug2024", &format!("~3.{max}")));
        assert!(!matches_req("2Aug2023", &format!("~3.{max}")));
        assert!(matches_req(&format!("3.{max}.1"), &format!("~3.{max}")));
        assert!(!matches_req("4rc1", &format!("~3.{max}")));
        assert!(!matches_req("1Aug2023", "~=1.5.0"));
        assert!(!matches_req("1Aug2023", &format!("~=1.{max}.0")));
        assert!(matches_req(&format!("1.{max}.1"), &format!("~=1.{max}.0")));
        assert!(!matches_req("3Aug2024", "==3.5.*"));
        assert!(!matches_req("3Aug2024", &format!("==3.{max}.*")));
        assert!(matches_req(&format!("3.{max}.1"), &format!("==3.{max}.*")));
        assert!(!matches_req("3Aug2024", &format!("==3.{max}.{max}.*")));
        assert!(matches_req(
            &format!("3.{max}.{max}.1"),
            &format!("==3.{max}.{max}.*")
        ));
        assert!(!matches_req("3Aug2024", &format!("~=3.{max}.{max}.0")));
        assert!(matches_req(
            &format!("3.{max}.{max}.1"),
            &format!("~=3.{max}.{max}.0")
        ));
        assert!(!matches_req("2Aug2023", &format!("^0.0.{max}")));
        assert!(matches_req(&format!("0.0.{max}.1"), &format!("^0.0.{max}")));
        assert!(matches_req(&format!("0.{max}.1"), &format!("^0.{max}")));
        assert!(!matches_req("1.0.0", &format!("^0.{max}")));
        assert!(matches_req(&format!("{max}.1"), &format!("^{max}")));
    }

    #[test]
    fn an_open_series_walks_past_every_saturated_earlier_component() {
        let max = u64::MAX.to_string();
        let wide = "99999999999999999999";
        let floor = format!("3.{max}.{max}.{max}");
        assert!(!matches_req("3Aug2024", &format!("=={floor}.*")));
        assert!(matches_req(&format!("{floor}.1"), &format!("=={floor}.*")));
        assert!(!matches_req("4.0", &format!("=={floor}.*")));
        assert!(matches_req(&format!("{floor}.9"), &format!("~{floor}")));
        assert!(!matches_req("3Aug2024", &format!("~{floor}")));
        assert!(!matches_req(
            "3Aug2024",
            &format!("==3.{wide}.{wide}.{wide}.*")
        ));
        assert!(matches_req(
            &format!("3.{wide}.{wide}.{wide}.1"),
            &format!("==3.{wide}.{wide}.{wide}.*")
        ));
        let compat = format!("3.{max}.{max}.{max}.0");
        assert!(!matches_req("3Aug2024", &format!("~={compat}")));
        assert!(matches_req(
            &format!("3.{max}.{max}.{max}.1"),
            &format!("~={compat}")
        ));
        let gapped = format!("3.{max}.{max}.4.{max}");
        assert!(!matches_req("3Aug2024", &format!("=={gapped}.*")));
        assert!(matches_req(
            &format!("{gapped}.2"),
            &format!("=={gapped}.*")
        ));
        assert!(!matches_req(
            &format!("3.{max}.{max}.5"),
            &format!("=={gapped}.*")
        ));
        assert!(!matches_req(
            &format!("3.{max}.{max}.4.1"),
            &format!("=={gapped}.*")
        ));
        assert!(matches_req(
            &format!("0.{max}.{max}.1"),
            &format!("^0.{max}.{max}")
        ));
        assert!(!matches_req("2Aug2023", &format!("^0.{max}.{max}")));
        assert!(matches_req(
            &format!("{max}.{max}.1"),
            &format!("=={max}.{max}.*")
        ));
        assert!(matches_req(&format!("{max}.1"), &format!("^{max}")));
    }
}
