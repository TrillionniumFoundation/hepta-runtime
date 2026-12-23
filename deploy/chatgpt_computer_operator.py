#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose retained Hepta controllers with an independent computer-use owner.

Existing definitions and routes remain exact. DC-compatible tools are namespaced
dc_ because read_multiple_files already has a different native Hepta schema.
Only the independent owner executes these tools; no DC process is contacted.
"""
from __future__ import annotations
import argparse
import copy
import json
import pathlib
import sys

from chatgpt_full_operator import (ActiveRequest, MODERN_VERSION,
    NativeProxy, error, private_token, request_era, valid_request)
from chatgpt_v11_layered_read import LayeredReadNativeProxy
from mcp_tool_contract import ToolContract, make_contract
from process_request_observation_pair import (ObservationPair, PinnedCatalogView,
    OBSERVATION, V12, CURRENT_PROFILE, CURRENT_NATIVE, CURRENT_ROUTE, canonical, require)


COMPUTER_READS = frozenset(('computer_capabilities', 'computer_screenshot',
    'hepta_call_result_page', 'get_tool_result', 'list_devices',
    'list_remote_tool_calls', 'ping', 'who_am_i'))


def normalized_tools(tools):
    """Make conservative transport hints explicit without changing input schemas."""
    result = copy.deepcopy(tools)
    for tool in result:
        hints = tool.setdefault('annotations', {})
        read = hints.setdefault('readOnlyHint', tool['name'] in COMPUTER_READS)
        hints.setdefault('destructiveHint', not read)
        hints.setdefault('idempotentHint', read)
        hints.setdefault('openWorldHint', True)
    return result


class CompatibilityContract(ToolContract):
    def verify(self, tools):
        super().verify(normalized_tools(tools))


def combined_contract(native, compatibility):
    tools = copy.deepcopy(native.tools)
    for definition in compatibility.tools:
        tool = copy.deepcopy(definition)
        if not tool['name'].startswith('computer_') and tool['name'] != 'hepta_call_result_page':
            tool['name'] = 'dc_' + tool['name']
        tools.append(tool)
    return ToolContract(make_contract(tools))


class ComputerOperatorProxy(NativeProxy):
    def __init__(self, native, compatibility, contract):
        super().__init__('http://127.0.0.1:1/mcp', 'unused-composition-token', contract)
        expected = combined_contract(native.contract, compatibility.contract)
        if expected.catalog_sha256 != contract.catalog_sha256:
            raise ValueError('reviewed combined contract does not match both owners')
        self.native, self.compatibility = native, compatibility

    def _reserve(self, request, remember=False):
        # Modern IDs can be reused after completion. Legacy session IDs keep
        # lifetime digests without a 4096-request ceiling; durable owner call
        # records remain separate from these transport correlation IDs.
        remember = remember and request_era(request)[0] != 'modern'
        ident = request['id']; key = (type(ident), ident)
        with self._active_lock:
            if self._closing.is_set():
                return None, error(ident, -32603, 'Facade input is closing', outcome='not_submitted', automatic_retry=False)
            if key in self._active or (remember and self._identity_digest(ident) in self._retired):
                return None, error(ident, -32600, 'Request identity has already been used', outcome='not_submitted', automatic_retry=False)
            context = ActiveRequest(request, self._owner, remember)
            self._active[key] = context
            return context, None

    def _schedule_cancel(self, context):
        with self._active_lock:
            child = getattr(context, 'child_request', None)
        if child is not None:
            proxy, request = child
            # A delayed parent cancellation must not target a newer child that
            # has legitimately reused the completed modern request's ID.
            with proxy._active_lock:
                if proxy._active.get(request.key) is request and not request.completed:
                    proxy._cancel_active({'requestId': request.ident})

    def _child(self, proxy, request, context):
        child, refused = proxy._reserve(request)
        if refused is not None:
            return refused
        try:
            if context is not None:
                with self._active_lock:
                    context.child_request = (proxy, child)
                    if context.cancel_requested or self._closing.is_set():
                        child.cancel_requested = True
                    # A parent EOF must never describe an outstanding child
                    # effect as definitely unsubmitted. Only its final reply
                    # can establish that result.
                    context.transmitting = True
            return proxy.dispatch(request, child)
        finally:
            proxy._finish(child)
            if context is not None:
                with self._active_lock:
                    context.child_request = None

    def _dispatch(self, request, context=None):
        invalid = valid_request(request, self.contract)
        if invalid is not None:
            return invalid
        method, ident = request['method'], request.get('id')
        era, version = request_era(request)
        if era == 'unsupported':
            return error(ident, -32022, 'Unsupported protocol version', supported=[MODERN_VERSION], requested=version)
        if era == 'invalid':
            return error(ident, -32602, 'Modern MCP request requires object clientCapabilities')
        if method.startswith('notifications/'):
            if method == 'notifications/cancelled':
                self._cancel_active(request['params'])
            return None
        if method == 'initialize' and era == 'modern':
            return error(ident, -32601, 'Modern MCP uses server/discover')
        if method == 'server/discover' and era != 'modern':
            return error(ident, -32601, 'Modern MCP discovery requires protocol metadata')
        if era == 'legacy' and method != 'initialize' and not self.legacy_ready:
            return error(ident, -32071, 'Legacy MCP initialization required before tool calls')
        if context is not None and (context.cancel_requested or self._closing.is_set()):
            return self._not_submitted(context, era)
        self.contract.verify_integrity()
        if method in ('initialize', 'server/discover', 'tools/list', 'ping'):
            for proxy in (self.native, self.compatibility):
                reply = self._child(proxy, request, context)
                if not isinstance(reply, dict) or 'error' in reply:
                    return reply
            if method == 'initialize':
                self.legacy_ready = True
                value = dict(reply['result'])
                value['serverInfo'] = {'name': 'hepta-runtime-full-operator', 'version': self.contract.catalog_sha256[:16]}
                value['capabilities'] = {'tools': {'listChanged': False}}
            elif method == 'server/discover':
                value = {'supportedVersions': [MODERN_VERSION], 'capabilities': {'tools': {'listChanged': False}}, 'cacheScope': 'private', 'ttlMs': 0}
            elif method == 'tools/list':
                value = {'tools': self.contract.tools, 'cacheScope': 'private', 'ttlMs': 0}
            else:
                value = {}
            return self._modern_result(ident, value) if era == 'modern' else {'jsonrpc': '2.0', 'id': ident, 'result': value}
        if method == 'tools/call':
            name = request['params']['name']
            routed = copy.deepcopy(request)
            if self.native.contract.allows(name):
                proxy = self.native
            else:
                proxy = self.compatibility
                if name.startswith('dc_'):
                    routed['params']['name'] = name[3:]
            reply = self._child(proxy, routed, context)
            if era == 'modern' and isinstance(reply, dict) and isinstance(reply.get('result'), dict):
                return self._modern_result(ident, reply['result'])
            return reply
        return error(ident, -32601, 'Unsupported method')

    def close(self, timeout=2.5):
        self.native.close(timeout=0)
        self.compatibility.close(timeout=0)
        super().close(timeout=timeout)


class ProcessObservationOperatorProxy(ComputerOperatorProxy):
    """Add one explicit original-owner read without changing retained routes."""
    def __init__(self, retained, observer, pair):
        pair.verify_integrity()
        require(retained.contract.catalog_sha256 == pair.retained_catalog_sha256,
            'observation requires its exact versioned retained full-operator view')
        original = retained.native.legacy
        require(isinstance(original.contract, PinnedCatalogView)
            and isinstance(observer.contract, PinnedCatalogView)
            and original.upstream == observer.upstream
            and original.token == observer.token
            and original.upstream.geturl() == pair.value['legacy_owner']['upstream']
            and str(retained.native.provenance.original_root) == pair.value['legacy_owner']['state_dir']
            and original.contract.catalog_sha256 == pair.legacy.catalog_sha256
            and original.contract.upstream_contract.catalog_sha256 == pair.upstream.catalog_sha256
            and observer.contract.upstream_contract.catalog_sha256 == pair.upstream.catalog_sha256
            and canonical(observer.contract.tools) == canonical(pair.observation.tools)
            and set(observer.contract.by_name) == {OBSERVATION}
            and 'process_start' in retained.native._original_effect_names,
            'observation must share the retained original process owner')
        # The inherited dispatch/cancellation machinery reserves the actual
        # child request. Old names go to the unchanged composition; only this
        # singleton can select the separately attested original-owner session.
        NativeProxy.__init__(self, 'http://127.0.0.1:1/mcp',
            'unused-observation-composition-token', pair.public)
        self.native, self.compatibility = retained, observer


def add_proxy_arguments(parser, *, stdio=False):
    """Shared explicit custody arguments; HTTP adds its own listener/auth options."""
    if stdio:
        parser.add_argument('--stdio', required=True, action='store_true')
    for prefix in ('', 'legacy-', 'predecessor-', 'computer-'):
        for name in ('upstream', 'token-file', 'contract', 'contract-sha256'):
            parser.add_argument('--' + prefix + name, required=True)
    for name in ('legacy-state', 'predecessor-state', 'native-state', 'combined-contract', 'combined-contract-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--retained-backends-current', action='store_true')
    parser.add_argument('--legacy-route-contract')
    parser.add_argument('--legacy-route-contract-sha256')
    parser.add_argument('--process-request-observation-pair')
    parser.add_argument('--process-request-observation-pair-sha256')
    parser.add_argument('--legacy-runtime-binary')
    parser.add_argument('--legacy-runtime-config')
    parser.add_argument('--acknowledge-full-operator', required=True, action='store_true')
    return parser


def build_proxy(args):
    """Create the same reviewed composition without starting any transport."""
    load = lambda p: ToolContract.load(getattr(args, p + 'contract'), getattr(args, p + 'contract_sha256'))
    current = getattr(args, 'retained_backends_current', False)
    route_path = getattr(args, 'legacy_route_contract', None)
    route_sha = getattr(args, 'legacy_route_contract_sha256', None)
    if bool(route_path) != bool(route_sha) or current != bool(route_path):
        raise ValueError('current retained backends require one explicitly pinned original routing contract')
    original_route = ToolContract.load(route_path, route_sha) if current else None
    selected = [getattr(args, name, None) for name in (
        'process_request_observation_pair', 'process_request_observation_pair_sha256',
        'legacy_runtime_binary', 'legacy_runtime_config')]
    requested = any(value is not None for value in selected)
    if requested and not all(type(value) is str and value for value in selected):
        raise ValueError('observation pair, digest and both original owner files are required together')
    legacy_contract = load('legacy_')
    native_contract = load('')
    predecessor_contract = load('predecessor_')
    legacy_token = private_token(args.legacy_token_file)
    pair = None
    if requested:
        pair = ObservationPair.load(selected[0], selected[1])
        pair.admit_local(upstream=args.legacy_upstream, state_dir=args.legacy_state,
            runtime_binary=selected[2], runtime_config=selected[3])
        require(canonical(legacy_contract.tools) == canonical(pair.legacy.tools),
            'observation pair differs from the selected retained legacy view')
        legacy_contract = PinnedCatalogView(legacy_contract, pair.upstream)
        if pair.value['profile'] == CURRENT_PROFILE:
            require(current and original_route.catalog_sha256 == CURRENT_ROUTE
                and native_contract.catalog_sha256 == CURRENT_NATIVE
                and predecessor_contract.catalog_sha256 == CURRENT_NATIVE,
                'current observation requires its exact 50/69 retained owner views')
            native_contract = PinnedCatalogView(native_contract, pair.upstream)
            predecessor_contract = PinnedCatalogView(predecessor_contract, pair.upstream)
    native = LayeredReadNativeProxy(args.upstream, private_token(args.token_file), native_contract,
        args.legacy_upstream, legacy_token, legacy_contract, args.legacy_state,
        args.predecessor_upstream, private_token(args.predecessor_token_file), predecessor_contract,
        args.predecessor_state, args.native_state, retained_backends_current=current,
        original_route_contract=original_route)
    compatibility = NativeProxy(args.computer_upstream, private_token(args.computer_token_file),
        CompatibilityContract.load(args.computer_contract, args.computer_contract_sha256), timeout=38)
    retained = ComputerOperatorProxy(native, compatibility,
        ToolContract.load(args.combined_contract, args.combined_contract_sha256))
    if pair is None:
        return retained
    observer = NativeProxy(args.legacy_upstream, legacy_token,
        PinnedCatalogView(pair.observation, pair.upstream), timeout=38)
    return ProcessObservationOperatorProxy(retained, observer, pair)


def main():
    parser = add_proxy_arguments(argparse.ArgumentParser(description=__doc__), stdio=True)
    args = parser.parse_args()
    proxy = build_proxy(args)
    proxy.serve(sys.stdin.buffer, sys.stdout.buffer)


if __name__ == '__main__':
    main()
