<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain_mcp\Traits;

use Symfony\Component\HttpFoundation\Request;

/**
 * Gives a kernel test the verified caller that MCP Sentinel 3 requires.
 *
 * MCP Sentinel 3.0.0 refuses a governed tool call unless the request carries
 * validated token claims that name an issuer, subject, client and tenant. The
 * trait sets the same request attribute Sentinel's authentication sets, so the
 * principal guard stays on and its own dispatcher seals the claims. MCP
 * Sentinel 2 has no such guard, and there the trait does nothing.
 */
trait McpPrincipalTestTrait {

  /**
   * Whether the installed MCP Sentinel requires a verified principal.
   *
   * The class name is a string because MCP Sentinel 2 does not ship it.
   */
  protected function sentinelRequiresPrincipal(): bool {
    return class_exists('Drupal\\mcp_sentinel\\Value\\McpPrincipalContext');
  }

  /**
   * Makes a request that carries a verified principal current.
   *
   * It is pushed over the main request, because claims on the main request
   * also select the OAuth client, and these tests use the role fallback.
   */
  protected function setUpMcpPrincipal(): void {
    if (!$this->sentinelRequiresPrincipal()) {
      return;
    }
    // Later 3.x releases read these tables during dispatch. Install the ones
    // the installed release declares.
    $this->container->get('module_handler')->loadInclude('mcp_sentinel', 'install');
    $tables = array_intersect([
      'mcp_sentinel_tenant_resource',
      'mcp_sentinel_kill_block',
      'mcp_sentinel_operator_binding',
    ], array_keys(mcp_sentinel_schema()));
    $this->installSchema('mcp_sentinel', array_values($tables));

    $stack = $this->container->get('request_stack');
    $request = $stack->getCurrentRequest()?->duplicate() ?? Request::create('/');
    $request->attributes->set('mcp_sentinel.token_claims', [
      'iss' => 'https://idp.example.com/realms/agents',
      'sub' => 'kernel-test-user',
      'azp' => 'kernel-test-client',
      'tenant' => 'kernel-test-tenant',
    ]);
    $stack->push($request);
  }

  /**
   * Makes a request without any principal current.
   */
  protected function dropMcpPrincipal(): void {
    $stack = $this->container->get('request_stack');
    $request = $stack->getCurrentRequest()?->duplicate() ?? Request::create('/');
    $request->attributes->remove('mcp_sentinel.token_claims');
    $stack->push($request);
  }

}
