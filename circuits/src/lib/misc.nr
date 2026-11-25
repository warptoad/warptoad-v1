use crate::types::internal::ProvenCommitLeaf;

pub fn check_root<let STRING_SIZE: u32>(
    commitment: ProvenCommitLeaf,
    local_root: Field,
    giga_root: Field,
    // just for debug
    commitment_name: str<STRING_SIZE>,
) {
    if commitment.giga.root == 0 {
        assert(
            commitment.local.root == local_root,
            f"commitment: {commitment_name} spend was local only but does not match local_root from public inputs",
        );
    } else {
        assert(
            commitment.giga.root == giga_root,
            f"commitment: {commitment_name} spend was *not* local and does not match giga_root from public inputs",
        );
    }
}

pub fn lower_or_equal(a: Field, b: Field) -> bool {
    !b.lt(a)
}
