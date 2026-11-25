use crate::types::internal::ProvenCommitLeaf;

pub fn check_root<let STRING_SIZE: u32>(
    commit: ProvenCommitLeaf,
    local_root: Field,
    giga_root: Field,
    // just for debug
    commit_name: str<STRING_SIZE>,
) {
    if commit.giga.root == 0 {
        assert(
            commit.local.root == local_root,
            f"commitment: {commit_name} spend was local only but does not match local_root from public inputs",
        );
    } else {
        assert(
            commit.giga.root == giga_root,
            f"commitment: {commit_name} spend was *not* local and does not match giga_root from public inputs",
        );
    }
}

pub fn lower_or_equal(a: Field, b: Field) -> bool {
    !b.lt(a)
}
