# Original B3 public entry routing

The current public-member adapter explicitly selects the original B3 public
source contract. The ordinary 64-component service constructor keeps its previous
entry and recursive-SCC selection rules.

The admitted Hepta contract already defines the first source function as the
entry while the emitted public symbol remains `f0`. It also accepts a direct
self call only when the last instruction is immediately returned with the exact
zero-to-three result tuple in its original order. That call stages arguments and
jumps within the same native frame. This adapter checks that exact contract and
recognizes only those self edges; it does not rewrite or remove any function.
Other self calls and every mutual cycle still select the G3 path, including in
unreachable functions. G3 still requires its original `f0` and explicitly refuses
unsupported loan/bulk operations. All original capacities remain fixed.

The first full source-domain check of the 166 public members on Runtime
`72880117634c1bb9aae88117193c681f1046c7b2` and Hepta
`03b2e88c5c4b512d72331cc9870909ef59ea5556` selected B3 for 164 members.
It refused `local_create_file` because its first source symbol is `f16`, and
`batch_plan` because its exact self-tail call was conservatively sent to the G3
loan/bulk refusal. Both refusal records remain available. The new routing
recognizes the existing B3 contract; a native failure remains terminal and never
causes another producer to be tried.

The checkpoint has 95 passing source controls, including nine new routing
controls, with no skipped or expected failures and no native calls. A complete
source recheck and actual compilation remain separate evidence. The original
64-component job runs unchanged on its previously selected Runtime commit.
