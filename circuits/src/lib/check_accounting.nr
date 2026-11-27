use crate::lib::misc::lower_or_equal;
use crate::types::{internal::ProvenCommitLeaf, private_inputs::CommitRecipientData};

// makes a array of indexes that point the same asset_id to the same index.
// so [a,c,a,b] -> [0,1,0,3]
// notice that "b" ends up at index 3 not 2. that is becuase the function matches up
// with the first occurance of that asset_id in the original order
// so you also get ur total in `check_accounting` to be [a,c,nothing,b]
// @TODO remove this and make the inputs provide these hints
// i dont like unconstraint functions the scare me :/
unconstrained fn get_totals_indexes<let SPENDS: u32, let SENDS: u32>(
    spend_commits: [ProvenCommitLeaf; SPENDS],
    real_spend_commits: u32,
    new_commits: [CommitRecipientData; SENDS],
    real_new_commits: u32,
) -> ([u32; SPENDS], [u32; SENDS]) {
    let mut s_indexes: [u32; SPENDS] = std::mem::zeroed();
    let mut r_indexes: [u32; SENDS] = std::mem::zeroed();
    //
    for i in 0..real_spend_commits {
        for j in 0..real_spend_commits {
            if (spend_commits[j].commit.asset_id == spend_commits[i].commit.asset_id) {
                s_indexes[i] = j;
                break;
            }
        }
    }
    for i in 0..real_new_commits {
        for j in 0..real_spend_commits {
            if (spend_commits[j].commit.asset_id == new_commits[i].asset_id) {
                r_indexes[i] = j;
                break;
            }
        }
    }
    (s_indexes, r_indexes)
}

// TODO naming
// but bassically this guy checks:
// spend_commits are spend. And amounts on new_commits add up
// then later join_split can check if owner owns those commitments
// same toadswap, but either checks owner can cancel or taker has sig,
// bassically circuit contracts can costumize how they check preCommitHash and ownerhash
// and some also want to do that for the new recipient commitments being created (like toadswap!)
pub fn check_accounting<let SPENDS: u32, let SENDS: u32>(
    new_commits: [CommitRecipientData; SENDS],
    real_new_commits: u32,
    spend_commits_and_roots: [ProvenCommitLeaf; SPENDS],
    real_spend_commits: u32,
) {
    // @Safety: we let prover dump commitments in any order. And then use a unconstraint function to get the indexes of both
    let (s_indexes, r_indexes) = unsafe {
        get_totals_indexes(
            spend_commits_and_roots,
            real_spend_commits,
            new_commits,
            real_new_commits,
        )
    };
    // seed asset_ids before the loop so we dont have to check asset_ids[i] == 0x00
    // also needs to be done here and not in loop below
    // since r/s_indexes point forward and check asset_ids before it is filled
    // a total is always from a spend commitment, so there are SPENDS totals. Also for the new commits
    let mut asset_ids: [Field; SPENDS] = std::mem::zeroed();
    for i in 0..SPENDS {
        asset_ids[i] = spend_commits_and_roots[i].commit.asset_id;
    }
    let mut spendable: [Field; SPENDS] = std::mem::zeroed();
    let mut spend: [Field; SPENDS] = std::mem::zeroed();
    for i in 0..SPENDS {
        if (i < real_spend_commits) {
            let total_index: u32 = s_indexes[i];
            assert(
                total_index < real_spend_commits,
                "total index points at a fake spend commitment",
            );
            let s_commit: ProvenCommitLeaf = spend_commits_and_roots[i];
            assert(
                asset_ids[total_index] == s_commit.commit.asset_id,
                "get_totals_indexes provided a asset_id mismatch",
            );
            spendable[total_index] += s_commit.commit.amount;
        }
    }
    for i in 0..SENDS {
        if (i < real_new_commits) {
            let total_index: u32 = r_indexes[i];
            // a total is always from a spend commitment, so this is compared to the amount of spend commitments
            assert(
                total_index < real_spend_commits,
                "total index points at a fake spend commitment",
            );
            let r_commit: CommitRecipientData = new_commits[i];
            // this also fails when the asset_id of this recipient commitment is not being spend at all
            // since then there is no total that has it's asset_id
            assert(
                asset_ids[total_index] == r_commit.asset_id,
                "get_totals_indexes provided a asset_id mismatch",
            );
            spend[total_index] += r_commit.amount;

            assert(lower_or_equal(r_commit.amount, spend[total_index]), "spend overflowed");
        }
    }
    for i in 0..SPENDS {
        assert(spend[i] == spendable[i], "spend and spendable need to add up exactly");
    }
}
