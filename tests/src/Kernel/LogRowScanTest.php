<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\audit_chain\AuditChainLogger;
use Drupal\audit_chain\LogRowScan;
use Drupal\KernelTests\KernelTestBase;
use Drupal\key\Entity\Key;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Id-range batches keep row order, gaps and limits stable on every driver.
 *
 * @group audit_chain
 *
 * @runTestsInSeparateProcesses
 */
#[Group('audit_chain')]
#[RunTestsInSeparateProcesses]
final class LogRowScanTest extends KernelTestBase {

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
    $this->installEntitySchema('user');
    $this->installAuditChainTables();
    $this->installConfig(['audit_chain']);
    Key::create([
      'id' => 'scan_key',
      'label' => 'Scan test key',
      'key_type' => 'authentication',
      'key_provider' => 'config',
      'key_provider_settings' => ['key_value' => 'scan-test-secret'],
    ])->save();
    $this->config('audit_chain.settings')->set('hash_key', 'scan_key')->save();
  }

  /**
   * Rows arrive in id order across batch boundaries and a deleted middle id.
   */
  public function testRowsArriveInIdOrderAcrossBatchesAndGaps(): void {
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 5; $n++) {
      $logger->log('scan', 'seed', ['n' => $n]);
    }
    $database = $this->container->get('database');
    $database->delete('audit_chain_log')->condition('id', 3)->execute();

    $ids = [];
    foreach (LogRowScan::inIdOrder($database, ['id'], 0, NULL, NULL, NULL, 2) as $row) {
      $ids[] = (int) $row->id;
    }
    $this->assertSame([1, 2, 4, 5], $ids);
  }

  /**
   * A through-id and a limit cut the walk without changing earlier rows.
   */
  public function testThroughIdAndLimitPreservePrefixOrder(): void {
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 6; $n++) {
      $logger->log('scan', 'seed', ['n' => $n]);
    }
    $database = $this->container->get('database');

    $through = [];
    foreach (LogRowScan::inIdOrder($database, ['id'], 0, 4, NULL, NULL, 2) as $row) {
      $through[] = (int) $row->id;
    }
    $this->assertSame([1, 2, 3, 4], $through);

    $limited = [];
    foreach (LogRowScan::inIdOrder($database, ['id'], 1, NULL, 3, NULL, 2) as $row) {
      $limited[] = (int) $row->id;
    }
    $this->assertSame([2, 3, 4], $limited);
  }

  /**
   * Extra conditions skip non-matching ids without reordering the rest.
   */
  public function testChannelFilterKeepsIdOrder(): void {
    $logger = $this->container->get('audit_chain.logger');
    $logger->log('alpha', 'seed', ['n' => 0]);
    $logger->log('beta', 'seed', ['n' => 1]);
    $logger->log('alpha', 'seed', ['n' => 2]);
    $logger->log('beta', 'seed', ['n' => 3]);
    $database = $this->container->get('database');

    $ids = [];
    foreach (LogRowScan::inIdOrder(
      $database,
      ['id', 'channel'],
      0,
      NULL,
      NULL,
      static function ($query): void {
        $query->condition('l.channel', 'beta');
      },
      2,
    ) as $row) {
      $ids[] = (int) $row->id;
      $this->assertSame('beta', (string) $row->channel);
    }
    $this->assertSame([2, 4], $ids);
  }

  /**
   * Intact-chain and tampered-chain verdicts stay the previous contract.
   */
  public function testVerifyIntactAndTamperedResults(): void {
    $logger = $this->container->get('audit_chain.logger');
    for ($n = 0; $n < 5; $n++) {
      $logger->log('scan', 'seed', ['n' => $n]);
    }

    $intact = $logger->verify();
    $this->assertTrue($intact['ok']);
    $this->assertNull($intact['broken_at']);
    $this->assertNull($intact['reason']);
    $this->assertSame(0, $intact['unkeyed_rows']);

    $this->container->get('database')->update('audit_chain_log')
      ->fields(['operation' => 'tampered'])
      ->condition('id', 4)
      ->execute();

    $tampered = $logger->verify();
    $this->assertFalse($tampered['ok']);
    $this->assertSame(4, $tampered['broken_at']);
    $this->assertSame(AuditChainLogger::REASON_TAMPERED, $tampered['reason']);
  }

}
