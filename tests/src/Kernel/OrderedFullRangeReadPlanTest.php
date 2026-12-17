<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\Core\Database\Database;
use Drupal\Core\Site\Settings;
use Drupal\KernelTests\KernelTestBase;
use Drupal\key\Entity\Key;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Full-range log reads must not seq-scan or sort on PostgreSQL.
 *
 * Failure mode: Drupal's pgsql driver renders orderBy('id', 'ASC') as
 * "ORDER BY id ASC NULLS FIRST". The ascending primary key cannot serve that
 * ordering, so verification, prefix sealing and exports planned as a sequential
 * scan plus a full sort of audit_chain_log. Those paths read every row in the
 * range, so the sort cost grows with the log.
 *
 * The test disables sequential scans and sorts for its session and runs
 * EXPLAIN on each full-range statement the module issued. A statement that
 * could only be answered by a scan or a sort still shows that node, so it
 * fails here whatever the table size.
 *
 * @group audit_chain
 *
 * @runTestsInSeparateProcesses
 */
#[Group('audit_chain')]
#[RunTestsInSeparateProcesses]
final class OrderedFullRangeReadPlanTest extends KernelTestBase {

  use AuditChainSchemaTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['system', 'user', 'key', 'encrypt', 'audit_chain'];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    if ($this->container->get('database')->driver() !== 'pgsql') {
      $this->markTestSkipped('Query-plan checks run on PostgreSQL only.');
    }
    $this->installEntitySchema('user');
    $this->installAuditChainTables();
    $this->installConfig(['audit_chain']);
    new Settings(['audit_chain_instance_id' => 'plan-test-instance'] + Settings::getAll());
    Key::create([
      'id' => 'plan_key',
      'label' => 'Plan test key',
      'key_type' => 'authentication',
      'key_provider' => 'config',
      'key_provider_settings' => ['key_value' => 'plan-test-secret'],
    ])->save();
  }

  /**
   * Verification walks the log through the primary key.
   */
  public function testVerifyWalksPrimaryKey(): void {
    $this->config('audit_chain.settings')->set('hash_key', 'plan_key')->save();
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 4; $n++) {
      $logger->log('plan', 'seed', ['n' => $n]);
    }

    $verdict = NULL;
    $statements = $this->captureFullRangeStatements(function () use ($logger, &$verdict): void {
      $verdict = $logger->verify();
    });

    $this->assertTrue($verdict['ok']);
    $this->assertNoScanOrSort($statements);
  }

  /**
   * Prefix sealing walks the prefix through the primary key.
   */
  public function testSealWalksPrimaryKey(): void {
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 3; $n++) {
      $logger->log('plan', 'seed', ['n' => $n]);
    }
    $this->config('audit_chain.settings')->set('hash_key', 'plan_key')->save();

    $seal = NULL;
    $statements = $this->captureFullRangeStatements(function () use ($logger, &$seal): void {
      $seal = $logger->sealPrefix(3, 'plan-test prefix');
    });

    $this->assertTrue($seal['sealed'], $seal['message'] ?? '');
    $this->assertNoScanOrSort($statements);
  }

  /**
   * Archive export walks the window through the primary key.
   */
  public function testArchiveExportWalksPrimaryKey(): void {
    $this->config('audit_chain.settings')->set('hash_key', 'plan_key')->save();
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 3; $n++) {
      $logger->log('plan', 'seed', ['n' => $n]);
    }

    $bundle = NULL;
    $statements = $this->captureFullRangeStatements(function () use (&$bundle): void {
      $bundle = $this->container->get('audit_chain.archive_bundle_exporter')->create();
    });

    $this->assertSame(3, $bundle['manifest']['window']['through_id'] ?? NULL);
    $this->assertNoScanOrSort($statements);
  }

  /**
   * Evidence export walks remaining rows through the primary key.
   */
  public function testEvidenceExportWalksPrimaryKey(): void {
    $this->config('audit_chain.settings')->set('hash_key', 'plan_key')->save();
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 3; $n++) {
      $logger->log('plan', 'seed', ['n' => $n]);
    }

    $run = NULL;
    $destination = 'file://' . $this->siteDirectory . '/plan-evidence.ndjson';
    $statements = $this->captureFullRangeStatements(function () use (&$run, $destination): void {
      $run = $this->container->get('audit_chain.evidence_exporter')->exportTo($destination);
    });

    $this->assertTrue($run['ok']);
    $this->assertSame(3, $run['delivered']);
    $this->assertNoScanOrSort($statements);
  }

  /**
   * Runs a callback and returns the full-range SELECTs on the log table.
   *
   * @return list<array{query: string, args: array}>
   *   Logged statements.
   */
  private function captureFullRangeStatements(callable $callback): array {
    $key = 'audit_chain_full_range_' . $this->randomMachineName();
    Database::startLog($key);
    $callback();
    $logged = Database::getLog($key);

    $statements = [];
    foreach ($logged as $entry) {
      $sql = (string) $entry['query'];
      if (!preg_match('/^\s*SELECT\b/i', $sql) || !preg_match('/audit_chain_log\b/', $sql)) {
        continue;
      }
      // MIN/MAX/COUNT are the single-row lookups covered by
      // LastRowLookupPlanTest; they are not the full-range walk.
      if (preg_match('/\b(?:MAX|MIN|COUNT)\s*\(/i', $sql)) {
        continue;
      }
      $hasOrder = (bool) preg_match('/\bORDER BY\b/i', $sql);
      $hasLimit = (bool) preg_match('/\bLIMIT\b/i', $sql);
      // The 1.x shape is ORDER BY without LIMIT. The replacement is a closed
      // id range with no ORDER BY. Both must stay on the primary key.
      $isRange = (bool) preg_match('/\bid\b/i', $sql)
        && (bool) preg_match('/(?:>=|>|<=|<)/', $sql);
      if (($hasOrder && !$hasLimit) || (!$hasOrder && $isRange)) {
        $statements[] = ['query' => $sql, 'args' => (array) $entry['args']];
      }
    }
    $this->assertNotEmpty($statements, 'The exercised path issued no full-range read on audit_chain_log.');
    return $statements;
  }

  /**
   * Fails when any statement's plan scans or sorts audit_chain_log.
   *
   * @param list<array{query: string, args: array}> $statements
   *   Statements captured by captureFullRangeStatements().
   */
  private function assertNoScanOrSort(array $statements): void {
    $database = $this->container->get('database');
    $database->query('SET enable_seqscan = off');
    $database->query('SET enable_sort = off');
    try {
      foreach ($statements as $statement) {
        $json = $database->query('EXPLAIN (FORMAT JSON) ' . $statement['query'], $statement['args'])->fetchField();
        $plan = json_decode((string) $json, TRUE, 512, JSON_THROW_ON_ERROR);
        $bad = $this->scanOrSortNodes($plan[0]['Plan']);
        $this->assertSame([], $bad, sprintf(
          "Plan scans or sorts the log table:\n%s\nNodes: %s",
          $statement['query'],
          implode(', ', $bad),
        ));
      }
    }
    finally {
      $database->query('RESET enable_seqscan');
      $database->query('RESET enable_sort');
    }
  }

  /**
   * Walks a JSON plan and lists Seq Scan and Sort nodes.
   *
   * @return list<string>
   *   Offending node descriptions.
   */
  private function scanOrSortNodes(array $node): array {
    $bad = [];
    $type = (string) ($node['Node Type'] ?? '');
    if (in_array($type, ['Sort', 'Incremental Sort'], TRUE)) {
      $bad[] = $type;
    }
    if ($type === 'Seq Scan' && str_ends_with((string) ($node['Relation Name'] ?? ''), 'audit_chain_log')) {
      $bad[] = 'Seq Scan on ' . $node['Relation Name'];
    }
    foreach ($node['Plans'] ?? [] as $child) {
      $bad = array_merge($bad, $this->scanOrSortNodes($child));
    }
    return $bad;
  }

}
