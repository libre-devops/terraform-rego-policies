package libredevops.logicapp.action_retry_policy

import rego.v1

_action(body) := {"resource_changes": [{
	"address": "azurerm_logic_app_action_custom.t",
	"mode": "managed",
	"type": "azurerm_logic_app_action_custom",
	"change": {"after": {"name": "HTTP_-_call", "body": json.marshal(body)}},
}]}

_http_no_retry := {"type": "Http", "inputs": {"method": "POST", "uri": "@parameters('x')"}}

_http_with_retry := {
	"type": "Http",
	"inputs": {"method": "POST", "uri": "@parameters('x')", "retryPolicy": {"type": "exponential", "count": 4}},
}

test_warns_on_top_level_http_without_retry if {
	count(warn) == 1 with input as _action(_http_no_retry)
}

test_silent_when_retry_present if {
	count(warn) == 0 with input as _action(_http_with_retry)
}

test_warns_on_nested_http_in_scope if {
	scope := {"type": "Scope", "actions": {"HTTP_-_call": _http_no_retry}}
	count(warn) == 1 with input as _action(scope)
}

test_silent_on_non_external_action if {
	count(warn) == 0 with input as _action({"type": "Compose", "inputs": {"x": 1}})
}

test_silent_on_apiconnection_with_retry if {
	apiconn := {"type": "ApiConnection", "inputs": {"host": {}, "retryPolicy": {"type": "none"}}}
	count(warn) == 0 with input as _action(apiconn)
}

test_warns_on_apiconnection_without_retry if {
	apiconn := {"type": "ApiConnection", "inputs": {"host": {}}}
	count(warn) == 1 with input as _action(apiconn)
}

# A webhook keeps it with its subscription.
test_the_message_says_where_it_belongs if {
	webhook := {"type": "HttpWebhook", "inputs": {"subscribe": {"method": "POST", "uri": "@parameters('x')"}}}
	some message in warn with input as _action(webhook)
	contains(message, "set one in its inputs.subscribe,")
	with_retry := {"type": "HttpWebhook", "inputs": {"subscribe": {"retryPolicy": {"type": "none"}}}}
	count(warn) == 0 with input as _action(with_retry)
}

test_a_name_for_the_action_in_the_message if {
	scope := {"type": "Scope", "actions": {"First": _http_no_retry, "Second": _http_no_retry}}
	count(warn) == 2 with input as _action(scope)
}

# azurerm_logic_app_action_http has no argument for it.
test_warns_on_an_action_that_cannot_carry_one if {
	count(warn) == 1 with input as {"resource_changes": [{
		"address": "azurerm_logic_app_action_http.t",
		"mode": "managed",
		"type": "azurerm_logic_app_action_http",
		"change": {"after": {"name": "HTTP_-_call", "method": "GET", "uri": "https://example.com"}},
	}]}
}

# Data that has a type of http is not a call.
test_silent_on_data_that_looks_like_a_call if {
	compose := {"type": "Compose", "inputs": {"actions": {"x": {"type": "http"}}}}
	count(warn) == 0 with input as _action(compose)
}
