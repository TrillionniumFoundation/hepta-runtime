use super::*;
use pretty_assertions::assert_eq;
use std::sync::Arc;
use std::sync::Mutex;

fn request() -> Value {
    json!({
        "model": "gpt-6.1-sol", "instructions": "Preserve the frozen public requirement.",
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": "检查完整输入，包括工具。"}]}],
        "tools": [{"type": "function", "name": "maintenance_read", "parameters": {"type": "object"}}],
        "tool_choice": "auto", "parallel_tool_calls": false,
        "reasoning": {"effort": "high", "summary": "auto"},
        "text": {"format": {"type": "text"}}, "store": false, "stream": true,
        "include": ["reasoning.encrypted_content"], "prompt_cache_key": "same-cell"
    })
}

fn count(tokens: u64) -> Value {
    json!({"object": "response.input_tokens", "input_tokens": tokens})
}

fn usage(input: u64, cached: u64, output: u64, reasoning: u64) -> Value {
    json!({"input_tokens": input, "input_tokens_details": {"cached_tokens": cached},
        "output_tokens": output, "output_tokens_details": {"reasoning_tokens": reasoning},
        "total_tokens": input + output})
}

#[test]
fn count_and_generation_keep_all_input_and_exact_output_cap() {
    let original = request();
    let counted = CountRequest::new(original.clone()).unwrap();
    let mut expected_count = original.clone();
    let fields = expected_count.as_object_mut().unwrap();
    for name in ["store", "stream", "include", "prompt_cache_key"] {
        fields.remove(name);
    }
    fields.insert("truncation".to_string(), json!("disabled"));
    assert_eq!(counted.count_body(), &expected_count);
    let mut budget = CellBudget::default();
    let reserved = budget
        .reserve(counted, &count(1000), /*output_limit*/ 2000)
        .unwrap();
    let mut expected_generation = original;
    expected_generation["max_output_tokens"] = json!(2000);
    expected_generation["truncation"] = json!("disabled");
    assert_eq!(reserved.wire_body(), &expected_generation);
    assert_eq!(
        serde_json::from_slice::<Value>(&serde_json::to_vec(reserved.wire_body()).unwrap())
            .unwrap(),
        expected_generation
    );
    assert_eq!(budget.held_or_charged(), 5000);
}

#[test]
fn cached_input_is_charged_and_reasoning_is_additional() {
    let mut budget = CellBudget::default();
    let reserved = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    assert_eq!(
        budget
            .complete(&reserved, &usage(1000, 999, 800, 600))
            .unwrap(),
        ObservedUsage {
            input_tokens: 1000,
            cached_input_tokens: 999,
            output_tokens: 800,
            reasoning_output_tokens: 600,
            conservative_charge: 2400,
        }
    );
    assert_eq!(budget.held_or_charged(), 2400);
}

#[test]
fn refusal_happens_before_oversized_reservation() {
    let mut budget = CellBudget::default();
    assert_eq!(
        budget.reserve(
            CountRequest::new(request()).unwrap(),
            &count(125_000),
            /*output_limit*/ 16
        ),
        Err(BoundError::BudgetExhausted)
    );
    assert_eq!(budget.held_or_charged(), 0);
}

#[test]
fn exact_limit_does_not_allow_another_request() {
    let mut budget = CellBudget::default();
    let reserved = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(124_968),
            /*output_limit*/ 16,
        )
        .unwrap();
    budget
        .complete(&reserved, &usage(124_968, 0, 16, 16))
        .unwrap();
    assert_eq!(
        budget.reserve(
            CountRequest::new(request()).unwrap(),
            &count(1),
            /*output_limit*/ 16
        ),
        Err(BoundError::BudgetExhausted)
    );
    assert_eq!(budget.held_or_charged(), 125_000);
}

#[test]
fn count_must_be_an_actual_nonzero_unsigned_count_shape() {
    for response in [
        json!({}),
        count(0),
        json!({"object": "response.input_tokens", "input_tokens": true}),
        json!({"object": "response.input_tokens", "input_tokens": -1}),
        json!({"object": "response.input_tokens", "input_tokens": 4.5}),
    ] {
        let mut budget = CellBudget::default();
        assert_eq!(
            budget.reserve(
                CountRequest::new(request()).unwrap(),
                &response,
                /*output_limit*/ 100
            ),
            Err(BoundError::MissingCount)
        );
    }
}

#[test]
fn output_bound_overflow_is_refused() {
    let mut budget = CellBudget::default();
    assert_eq!(
        budget.reserve(
            CountRequest::new(request()).unwrap(),
            &count(1),
            /*output_limit*/ u64::MAX
        ),
        Err(BoundError::BudgetExhausted)
    );
}

#[test]
fn hidden_context_and_mutable_external_inputs_are_refused() {
    for (name, value) in [
        ("previous_response_id", json!("old-response")),
        ("conversation", json!("saved-conversation")),
        ("unknown_field", json!("unknown")),
        (
            "client_metadata",
            json!({"unproven_context": "not counted"}),
        ),
        ("stream_options", json!({"unproven_generation": true})),
    ] {
        let mut body = request();
        body[name] = value;
        assert_eq!(CountRequest::new(body), Err(BoundError::UnsupportedRequest));
    }
    let mut body = request();
    body["input"] =
        json!([{"type": "input_image", "image_url": "https://example.invalid/mutable"}]);
    assert_eq!(CountRequest::new(body), Err(BoundError::UnsupportedRequest));
}

#[test]
fn model_or_effort_cannot_be_substituted() {
    let mut body = request();
    body["model"] = json!("another-model");
    assert_eq!(CountRequest::new(body), Err(BoundError::UnsupportedRequest));
    let mut body = request();
    body["reasoning"]["effort"] = json!("low");
    assert_eq!(CountRequest::new(body), Err(BoundError::UnsupportedRequest));
}

#[test]
fn missing_reasoning_does_not_release_the_reservation() {
    let mut budget = CellBudget::default();
    let reserved = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    let mut incomplete = usage(1000, 0, 10, 0);
    incomplete
        .as_object_mut()
        .unwrap()
        .remove("output_tokens_details");
    assert_eq!(
        budget.complete(&reserved, &incomplete),
        Err(BoundError::MissingUsage)
    );
    assert_eq!(budget.held_or_charged(), 5000);
    assert_eq!(
        budget.reserve(
            CountRequest::new(request()).unwrap(),
            &count(1),
            /*output_limit*/ 16
        ),
        Err(BoundError::Halted)
    );
}

#[test]
fn default_zero_usage_does_not_refund_any_cost() {
    let mut budget = CellBudget::default();
    let reserved = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    assert_eq!(
        budget.complete(&reserved, &usage(0, 0, 0, 0)),
        Err(BoundError::InvalidUsage)
    );
    assert_eq!(budget.held_or_charged(), 5000);
}

#[test]
fn provider_bound_violation_is_retained_and_halts() {
    for observed in [
        usage(1001, 0, 1, 0),
        usage(1, 0, 2001, 0),
        usage(1, 2, 1, 0),
        usage(1, 0, 1, 2),
    ] {
        let mut budget = CellBudget::default();
        let reserved = budget
            .reserve(
                CountRequest::new(request()).unwrap(),
                &count(1000),
                /*output_limit*/ 2000,
            )
            .unwrap();
        assert_eq!(
            budget.complete(&reserved, &observed),
            Err(BoundError::InvalidUsage)
        );
        assert_eq!(budget.held_or_charged(), 5000);
    }
}

#[test]
fn stale_or_foreign_completion_cannot_release_a_new_request() {
    let mut budget = CellBudget::default();
    let old = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    budget.complete(&old, &usage(1000, 0, 800, 600)).unwrap();
    let _new = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    assert_eq!(
        budget.complete(&old, &usage(1000, 0, 800, 600)),
        Err(BoundError::ForeignCompletion)
    );
    assert_eq!(budget.held_or_charged(), 7400);
}

#[test]
fn an_abandoned_request_cannot_be_retried_with_the_same_reserve() {
    let mut budget = CellBudget::default();
    let _reserved = budget
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    budget.abandon();
    assert_eq!(
        budget.reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000
        ),
        Err(BoundError::Halted)
    );
    assert_eq!(budget.held_or_charged(), 5000);
}

#[test]
fn concurrent_request_reservations_do_not_share_the_same_tokens() {
    let budget = Arc::new(Mutex::new(CellBudget::default()));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let budget = Arc::clone(&budget);
        threads.push(std::thread::spawn(move || {
            budget
                .lock()
                .unwrap()
                .reserve(
                    CountRequest::new(request()).unwrap(),
                    &count(1000),
                    /*output_limit*/ 2000,
                )
                .is_ok()
        }));
    }
    assert_eq!(
        threads
            .into_iter()
            .map(|thread| u32::from(thread.join().unwrap()))
            .sum::<u32>(),
        1
    );
    assert_eq!(budget.lock().unwrap().held_or_charged(), 5000);
}

#[test]
fn completion_from_another_cell_cannot_refund_identical_request() {
    let mut first = CellBudget::default();
    let mut second = CellBudget::default();
    let foreign = first
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    let _own = second
        .reserve(
            CountRequest::new(request()).unwrap(),
            &count(1000),
            /*output_limit*/ 2000,
        )
        .unwrap();
    assert_eq!(
        second.complete(&foreign, &usage(1000, 0, 800, 600)),
        Err(BoundError::ForeignCompletion)
    );
    assert_eq!(second.held_or_charged(), 5000);
}

#[test]
fn every_hosted_or_unknown_tool_is_refused_before_counting() {
    for kind in [
        "image_generation",
        "future_hosted_tool",
        "mcp",
        "web_search",
        "file_search",
    ] {
        let mut body = request();
        body["tools"] = json!([{"type": kind}]);
        assert_eq!(CountRequest::new(body), Err(BoundError::UnsupportedRequest));
    }
}

#[test]
fn adaptive_request_receives_maximum_remaining_cap_after_full_prior_charge() {
    let mut budget = CellBudget::default();
    let first = budget
        .reserve_remaining(CountRequest::new(request()).unwrap(), &count(1000))
        .unwrap();
    assert_eq!(first.wire_body()["max_output_tokens"], 62000);
    assert_eq!(first.maximum_charge(), 125000);
    assert_eq!(
        budget
            .complete(&first, &usage(1000, 999, 800, 600))
            .unwrap()
            .conservative_charge,
        2400
    );
    let second = budget
        .reserve_remaining(CountRequest::new(request()).unwrap(), &count(1001))
        .unwrap();
    assert_eq!(second.wire_body()["max_output_tokens"], 60799);
    assert_eq!(budget.held_or_charged(), 124999);
}

#[test]
fn remaining_cap_refuses_unknown_counts_and_fewer_than_sixteen_output_tokens() {
    let mut budget = CellBudget::default();
    for raw in [
        json!({}),
        json!({"object":"response.input_tokens"}),
        count(0),
    ] {
        assert_eq!(
            budget.reserve_remaining(CountRequest::new(request()).unwrap(), &raw),
            Err(BoundError::MissingCount)
        );
    }
    for value in [124969, 125000, u64::MAX] {
        assert_eq!(
            budget.reserve_remaining(CountRequest::new(request()).unwrap(), &count(value)),
            Err(BoundError::BudgetExhausted)
        );
    }
    assert_eq!(budget.held_or_charged(), 0);
    let exact = budget
        .reserve_remaining(CountRequest::new(request()).unwrap(), &count(124968))
        .unwrap();
    assert_eq!(exact.wire_body()["max_output_tokens"], 16);
    assert_eq!(budget.held_or_charged(), 125000);
}

#[test]
fn repeated_adaptive_requests_cannot_reset_pending_or_halted_allowance() {
    let mut budget = CellBudget::default();
    let first = budget
        .reserve_remaining(CountRequest::new(request()).unwrap(), &count(1))
        .unwrap();
    assert_eq!(
        budget.reserve_remaining(CountRequest::new(request()).unwrap(), &count(1)),
        Err(BoundError::RequestAlreadyInFlight)
    );
    assert_eq!(
        budget
            .complete(&first, &usage(1, 0, 62499, 62499))
            .unwrap()
            .conservative_charge,
        124999
    );
    assert_eq!(
        budget.reserve_remaining(CountRequest::new(request()).unwrap(), &count(1)),
        Err(BoundError::BudgetExhausted)
    );
    budget.abandon();
    assert_eq!(
        budget.reserve_remaining(CountRequest::new(request()).unwrap(), &count(1)),
        Err(BoundError::Halted)
    );
    assert_eq!(budget.held_or_charged(), 124999);
}

#[test]
fn validated_usage_does_not_release_tokens_before_durable_commit() {
    let mut budget = CellBudget::default();
    let reservation = budget
        .reserve_remaining(CountRequest::new(request()).unwrap(), &count(1000))
        .unwrap();
    assert_eq!(
        budget
            .validate_completion(&reservation, &usage(1000, 999, 800, 600))
            .unwrap()
            .conservative_charge,
        2400
    );
    assert_eq!(budget.held_or_charged(), 125000);
    budget.abandon();
    assert_eq!(
        budget.complete(&reservation, &usage(1000, 999, 800, 600)),
        Err(BoundError::Halted)
    );
    assert_eq!(budget.held_or_charged(), 125000);
}
