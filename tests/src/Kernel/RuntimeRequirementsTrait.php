<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\audit_chain\Hook\AuditChainRequirements;
use Drupal\Core\Extension\Requirement\RequirementSeverity;

/**
 * Exercises the runtime hook the installed core uses for its status report.
 */
trait RuntimeRequirementsTrait {

  /**
   * Reads requirements through the module handler, asserting hook discovery.
   *
   * @return array<string, array<string, mixed>>
   *   Runtime findings keyed by requirement ID.
   */
  private function runtimeRequirements(): array {
    $module_handler = $this->container->get('module_handler');
    $this->assertTrue($module_handler->hasImplementations('runtime_requirements', 'audit_chain'));
    $requirements = $module_handler->invoke('audit_chain', 'runtime_requirements');
    $this->assertIsArray($requirements);
    return $requirements;
  }

  /**
   * Severity value the status report uses on this core version.
   *
   * @param string $level
   *   One of ok, crit, warn.
   *
   * @return \Drupal\Core\Extension\Requirement\RequirementSeverity
   *   The severity the status report uses.
   */
  private function requirementSeverity(string $level): RequirementSeverity {
    return AuditChainRequirements::severity($level);
  }

}
