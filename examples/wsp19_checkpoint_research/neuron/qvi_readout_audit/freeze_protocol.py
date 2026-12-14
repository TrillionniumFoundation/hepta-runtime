"""Recover the original pre-forward frozen protocol from its retained transcript.
This generator was reconstructed after scratch reset; only the emitted protocol
claims its old identity, and must match the independently recorded SHA exactly.
"""
from pathlib import Path
import hashlib
import json

P={
'schema':'qvi90-fixed-support-head-audit-v1',
'frozen_utc':'2026-12-14T04:04:30.630992+00:00',
'new_test_scores_seen_at_freeze':False,
'science_scope':'Original PenDigits classification. Known development replay and one fixed readout study; not trading, unknown-law or full166 training.',
'parents':['trained_raw','trained_anchored_folded'],
'parent_selection':'Both fixed archived seed271 epoch20 models. Never select between them by new results.',
'arm_count':10,
'arms_per_parent':['parent','full_direct','full_gd','bias_only_direct','physical_weights_only_direct'],
'coordinate_system':{
 'R':'Y-X@theta0',
 'X':'concatenate((f-mu)/scale,constant1), shape n by9',
 'export_delta':'dW=delta[:8]/scale[:,None]; db=delta[8]-mu@dW; Wnew=Wparent+dW; bnew=bparent+db',
 'gauge_retention':'Add represented delta to original uncentered parent; never replace parent by theta0.',
 'gram':'sym(X.T@X/n)+0.001I9; sym(A)=(A+A.T)/2',
 'lambda_coordinates':'All9 standardized delta rows including constant bias; not native physical-head norm.',
 'mu':'FP64 mean of only5999 fit features',
 'objective':'sum_rows ||X@delta-R||_2^2/n +0.001*||delta||_F^2',
 'parent_theta':'rows0:8=scale[:,None]*Wparent; row8=bparent+mu@Wparent',
 'rhs':'X.T@R/n','ridge_lambda':.001,
 'scale':'maximum(sqrt(mean((f-mu)^2)),1e-4); population standard deviation on only fit rows',
 'target':'onehot(label)-0.1; true class0.9, other classes-0.1',
 'theta0':'parent_theta minus per-row mean across10classes; used only to construct residual target',
 'zero_update':'Preserve original word whenever represented update is zero.'},
'data':{
 'archive_train_only_sha256':'f2fa113df27bcb7b79f8131e0477b7560b5d44c6788aeccd9bbe92bcb9e47160',
 'development_rows':1495,
 'fit_and_development_source':'Only official train7494 with fixed archived indices. These development rows selected original parent epochs and are exposed.',
 'fit_rows':5999,
 'official_archive_sha256':'1e02bea023613c2b11c9492f6f34caf975420455934f3527d270cee9a1f03b64',
 'official_archive_url':'https://archive.ics.uci.edu/static/public/81/pen+based+recognition+of+handwritten+digits.zip',
 'official_members':['pendigits.tra','pendigits.tes'],
 'official_test_role':'Not used by these original QVI fits/current candidate selection. Public and previously exposed to the different PEN family; not globally unseen.',
 'official_test_rows':3498,'official_train_must_equal_archived_train':True,
 'original_split_sha256':'ebfc06efe1a440a93699e851fe9a31801e87290337905a02ad7781ef06732e20',
 'test_download_parse_and_score_after_candidate_seal':True},
'direct_residual_gate':{
 'failure':'Preserve failure and stop before official-test scoring.',
 'normalization':'norm_inf(G@delta-B)/(1+norm_inf(G)*norm_inf(delta)+norm_inf(B))',
 'normalized_infinity_max':1e-10},
'feature_extractor':{'age_cells':8,'arm':'qvi','batch':64,'dimensions':8,'dtype':'float64',
 'field':'features','function':'numpy_oracle.forward','one_extraction_per_parent_and_sample':True,
 'repeats_per_position':10,'source_is_numpy_not_rust_execution':True,
 'source_sha256':'57dbe6a76220da09e29e55ca53a071c67cd9d25bff9e0ea447449e6475ede199',
 'spacing':.05,'unique_positions':8},
'gradient':{
 'checkpoint_selection':'First iteration meeting fixed threshold, otherwise final budget iterate; never use development/test metrics.',
 'gradient':'2*(G@delta-B)','initial_delta':'zeros9x10','maximum_iterations':200000,
 'objective_same_as_direct':True,
 'on_budget_exhaustion':'Retain candidate and report nonconvergence; no added iterations or tuning.',
 'relative_gradient_definition':'norm_F(gradient)/(1+2norm_F(B))','relative_gradient_stop_le':1e-12,
 'step':'1/((eigvalsh(G)[-1]+eigvalsh(G)[0])*(1+1e-12))'},
'metrics':{'accuracy':'first-index argmax','all10arms':True,'all_negative_results_retained':True,
 'brier':'sum over10classes squared probability error, then mean over samples; no division by10',
 'cross_entropy':'stable logsumexp minus true logit, mean over samples',
 'paired_per_sample':['correct_to_wrong','wrong_to_correct','prediction_changes','CE_improved/degraded/unchanged','Brier_improved/degraded/unchanged','worst_loss_increase','exact signs plus abs1e-12 diagnostic neutral band'],
 'splits':['fit','development','official_test']},
'native_packet':{'A':'G already contains ridge.81 little-endian F64 row-major,648bytes',
 'native_double_ridge_forbidden':True,'packet_bytes':1368,
 'result':'10 by9 little-endian F64, transpose to delta9by10',
 'rhs':'B transpose:10 contiguous RHS vectors of length9;90 little-endian F64,720bytes',
 'scope':'Separate fixed numerical-backend verification; not an eleventh selected efficacy arm.'},
'old_fixture_qualification':{'all_rows':1495,
 'failure':'Retain failure receipts; no fit or official-test scoring if either existing fixture fails.',
 'maximum_mass_error_lt':1e-11,'retained_torch_argmax_disagreements_required':0,
 'source':'codex-rs/hepta-neuron/tests/hcsn_qvi_trained_predictions.rs at b49ecb2b7b88c95a855572b815bc514ac8413ca2',
 'trained_anchored_folded':{'correct':1357,'max_absolute_logit_error_le':.0002,'rms_logit_error_le':3e-5},
 'trained_raw':{'correct':1135,'max_absolute_logit_error_le':3e-5,'rms_logit_error_le':4e-6}},
'restrictions':['No new model training or physical updates.','No development/test hyperparameter tuning or raw/anchored selection.',
 'MSE ridge is not the original cross-entropy training objective.',
 'Direct/GD conclusions apply only to this fixed-feature convex problem, not full166 BP.',
 'Original development selection and previous official-test family exposure remain disclosed.'],
'runtime':{'accelerator':'cpu','numpy':'2.3.5','preferred_provider':'kaggle','python_major_minor':[3,12],
 'single_thread':True,'timeout_seconds':1800},
'candidate_seal':{'all_eight_edits_before_test':True,
 'checks':['deserialize complete artifact','header and76hidden words exact','declared word support exact','finite parameters','complete SHA256','same feature-dependent oracle head expression'],
 'parent_bits_used_for_metrics':True,'training_feature_gram_and_rhs_saved':True},
'support':{'artifact_bytes':1526,'bias_only_allowed_words':list(range(80,90)),
 'bias_only_solve':'delta[:8]=0; delta[8]=B[8]/G[8,8]',
 'format':'HCSNQ001','full_direct_solve':'numpy.linalg.solve(G,B)','full_max_changed_words':90,
 'head_shape':[9,10],'immutable_header_bytes':198,'immutable_hidden_binary64_words':76,'immutable_prefix_bytes':806,
 'norm_policy':'No added norm cap. Exact protected bytes and allowed support are mandatory. Report native and standardized displacement norms; no quality protection claim.',
 'weights_only_allowed_words':list(range(80)),
 'weights_only_constraint':'delta[8]=(mu/scale)@delta[:8]; M=[I8;(mu/scale).T]; solve M.T@G@M U=M.T@B. Native bias keeps original bits.'}
}
MAIN='b49ecb2b7b88c95a855572b815bc514ac8413ca2'
UPSTREAM='c3a090dc05ece8a6c821cd9fc39fd489ec33d38b'
F='codex-rs/hepta-neuron/fixtures/hcsn_qvi/'
N='research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/'
T='research/hcsn_continuous_boundary/experiments/primary_training/'
rows=[
(MAIN,F+'trained_raw.hcsnq',1526,'143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299'),
(MAIN,F+'trained_anchored_folded.hcsnq',1526,'0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26'),
(MAIN,F+'TRAINED_EXPORT.json',2307,'f8369fed1093c149e395cb858389fba0f4016a9bd27b04dac9422e1f9e177a71'),
(MAIN,F+'development_inputs.bin',240715,'ea7433fb6da645255eabed3b2ef3540fdb44fcc0e01ddad47335bb6cbd8430d6'),
(MAIN,F+'trained_raw.torch_logits.bin',59816,'fd39bbf532769494bf90e38c403e59051c1e5b54415d508e361f314def079505'),
(MAIN,F+'trained_anchored_folded.torch_logits.bin',59816,'8572e98e2d0d3eb1fa79b4421b91ac9fbd926018ee5b30cc78415d5621c352cc'),
(UPSTREAM,N+'model_format.py',2252,'85ffa65a857a44df54cbc4b7705d47ece6b3d441fe8cd06e01ca53e4ad806d48'),
(UPSTREAM,N+'export_trained.py',5695,'f231fba9c8280ca4c9b47d17922d5faaabfb85395d5bd92039ce032765eced25'),
(UPSTREAM,N+'fixtures/numpy_oracle.py',13825,'57dbe6a76220da09e29e55ca53a071c67cd9d25bff9e0ea447449e6475ede199'),
(UPSTREAM,N+'SOURCE_IDENTITY.json',3133,'76aafa9730722d51e517248bdaf2e1c3c71681a99bf91dcd4e5fb4960d552f0e'),
(UPSTREAM,T+'ARCHIVE_MANIFEST.json',53065,'cd04d9c9cad9b5da97943c1d6fe4b7fcbba47df67d04b8ba4921d7675fa88c6e'),
(UPSTREAM,T+'SUMMARY.json',22543,'850cd1eb674a4fe50821f7046af79e07cf62eeda69b15ca884634236c1973492'),
(UPSTREAM,T+'archives/training_seed271_initial.tar.gz',287343,'1ab993099dd0be33c78316837a4edd29f5377957fa7f7ae4f188a9eae40f4fd6'),
(UPSTREAM,T+'archives/training_seed271_anchor_resume.tar.gz',283778,'6c7d1f8c118305212db55db0c2a7e2e8665d8a2d0747cf47db4ca44a35d55499')]
P['source_bindings']=[{'ref':ref,'path':path,'bytes':size,'sha256':digest,
 'url':'https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/'+ref+'/'+path}
 for ref,path,size,digest in rows]

if __name__=='__main__':
    raw=(json.dumps(P,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    digest=hashlib.sha256(raw).hexdigest()
    expected='a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23'
    assert digest==expected,(len(raw),digest)
    with (Path(__file__).parent/'PROTOCOL_FROZEN.json').open('xb') as output:output.write(raw)
    print(len(raw),digest)
