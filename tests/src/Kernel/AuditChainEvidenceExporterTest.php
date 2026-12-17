<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\audit_chain\EvidenceExporter;
use Drupal\KernelTests\KernelTestBase;
use Drupal\key\Entity\Key;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Kernel tests for the off-system evidence export.
 *
 * Local-only evidence does not leave the writer's trust boundary. The contract
 * under test: verified chain rows export as versioned, data-minimized NDJSON
 * to an independently controlled destination, with per-destination checkpoint
 * semantics — a failed delivery leaves the checkpoint for retry (at-least-once,
 * duplicates possible and documented), replay re-emits history without moving
 * the checkpoint backwards, and a failing scheduled verification blocks export
 * so unverified evidence is never presented as verified.
 *
 * @group audit_chain
 *
 * @runTestsInSeparateProcesses
 */
#[Group('audit_chain')]
#[RunTestsInSeparateProcesses]
final class AuditChainEvidenceExporterTest extends KernelTestBase {

  use AuditChainSchemaTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'key',
    'encrypt',
    'audit_chain',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installAuditChainTables();
    $this->installConfig(['system', 'audit_chain']);

    Key::create([
      'id' => 'chain_key',
      'label' => 'chain_key',
      'key_type' => 'authentication',
      'key_provider' => 'config',
      'key_provider_settings' => ['key_value' => 'secret-hmac-material'],
    ])->save();
    $this->config('audit_chain.settings')->set('hash_key', 'chain_key')->save();
  }

  /**
   * Writes $count chain rows on a channel.
   */
  private function writeRows(int $count, string $channel = 'personnel'): void {
    $logger = \Drupal::service('audit_chain.logger');
    for ($i = 0; $i < $count; $i++) {
      $logger->log($channel, 'field_read', ['id' => (string) $i, 'secret_note' => 'metadata-payload']);
    }
  }

  /**
   * A file URI in the test's temp directory.
   */
  private function destination(string $name = 'evidence.ndjson'): string {
    return 'file://' . $this->siteDirectory . '/' . $name;
  }

  /**
   * Builds the NDJSON the previous release emitted for these ids.
   *
   * @param list<int> $ids
   *   Row ids in the expected export order.
   */
  private function ndjsonForIds(array $ids): string {
    $database = $this->container->get('database');
    $payload = '';
    foreach ($ids as $id) {
      $record = $database->select('audit_chain_log', 'a')
        ->fields('a', [
          'id',
          'channel',
          'timestamp',
          'uid',
          'operation',
          'entity_type',
          'bundle',
          'entity_id',
          'prev_hash',
          'row_hash',
          'key_id',
        ])
        ->condition('a.id', $id)
        ->execute()
        ->fetch();
      $this->assertNotFalse($record, sprintf('Expected log row %d to exist.', $id));
      $this->assertIsObject($record);
      $row = [
        'contract_version' => EvidenceExporter::CONTRACT_VERSION,
        'id' => (int) $record->id,
        'channel' => (string) $record->channel,
        'operation' => (string) $record->operation,
        'timestamp' => (int) $record->timestamp,
        'uid' => (int) $record->uid,
        'entity_type' => $record->entity_type,
        'bundle' => $record->bundle,
        'entity_id' => $record->entity_id,
        'prev_hash' => $record->prev_hash,
        'row_hash' => $record->row_hash,
        'key_id' => $record->key_id,
      ];
      $payload .= json_encode($row, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n";
    }
    return $payload;
  }

  /**
   * Reads exported NDJSON lines (excluding the batch header lines).
   */
  private function exportedRows(string $name = 'evidence.ndjson'): array {
    $path = str_replace('file://', '', $this->destination($name));
    if (!file_exists($path)) {
      return [];
    }
    $rows = [];
    foreach (array_filter(explode("\n", (string) file_get_contents($path))) as $line) {
      $decoded = json_decode($line, TRUE);
      if (isset($decoded['id'])) {
        $rows[] = $decoded;
      }
    }
    return $rows;
  }

  /**
   * Export delivers new rows, checkpoints, and resumes with only new rows.
   */
  public function testExportCheckpointsAndResumes(): void {
    $this->writeRows(3);
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    $run = $exporter->exportTo($this->destination());
    $this->assertTrue($run['ok'], 'A healthy chain must export.');
    $this->assertSame(3, $run['delivered']);
    $this->assertCount(3, $this->exportedRows());

    $this->writeRows(2);
    $run = $exporter->exportTo($this->destination());
    $this->assertSame(2, $run['delivered'],
      'A second export must deliver only rows after the checkpoint.');
    $this->assertCount(5, $this->exportedRows());
  }

  /**
   * The checkpoint status reads the backlog without exporting or labelling.
   */
  public function testCheckpointStatusReadsWithoutExporting(): void {
    $this->writeRows(3);
    $this->writeRows(2, 'other');
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    $this->assertSame(
      ['last_id' => 0, 'time' => NULL, 'remaining' => 5],
      $exporter->checkpointStatus($this->destination()),
    );
    $this->assertSame([], $this->exportedRows(), 'Reading the status must not export.');

    $exporter->exportTo($this->destination(), NULL, NULL, 2);
    $status = $exporter->checkpointStatus($this->destination());
    $this->assertSame(2, $status['last_id']);
    $this->assertIsInt($status['time']);
    $this->assertSame(3, $status['remaining']);
    $this->assertSame(2, $exporter->checkpointStatus($this->destination(), 'other')['remaining']);
    $this->assertSame(['last_id', 'time', 'remaining'], array_keys($status));
  }

  /**
   * Replay re-emits from a requested id without moving the checkpoint back.
   */
  public function testReplayReEmitsWithoutMovingCheckpointBackwards(): void {
    $this->writeRows(3);
    $exporter = \Drupal::service('audit_chain.evidence_exporter');
    $exporter->exportTo($this->destination());

    $replay = $exporter->exportTo($this->destination('replay.ndjson'), 1);
    $this->assertSame(3, $replay['delivered'],
      'Replay from id 1 must re-emit the full history.');

    $this->writeRows(1);
    $run = $exporter->exportTo($this->destination());
    $this->assertSame(1, $run['delivered'],
      'The primary checkpoint must be unaffected by a replay to another destination.');
  }

  /**
   * The export is data-minimized and versioned.
   */
  public function testExportIsDataMinimizedAndVersioned(): void {
    $this->writeRows(1);
    \Drupal::service('audit_chain.evidence_exporter')->exportTo($this->destination());

    $rows = $this->exportedRows();
    $this->assertCount(1, $rows);
    $row = $rows[0];
    foreach (['id', 'channel', 'operation', 'timestamp', 'uid', 'prev_hash', 'row_hash', 'contract_version'] as $key) {
      $this->assertArrayHasKey($key, $row, "Exported rows must carry '$key'.");
    }
    foreach (['metadata', 'ip_address', 'user_agent', 'entity_label'] as $key) {
      $this->assertArrayNotHasKey($key, $row, "Exported rows must NOT carry '$key' (data minimization).");
    }

    $raw = (string) file_get_contents(str_replace('file://', '', $this->destination()));
    $this->assertStringNotContainsString('metadata-payload', $raw,
      'Row metadata payloads must never leave the system.');
    $this->assertStringNotContainsString('secret-hmac-material', $raw,
      'Signing key material must never leave the system.');
  }

  /**
   * Export bytes match the previous release: id order, same JSON flags.
   *
   * Each expected row is loaded by primary key, independently of the
   * ordered scan, then encoded the way EvidenceExporter encodes it. A gap
   * in the log must not change that contract.
   */
  public function testExportNdjsonMatchesIdOrderContract(): void {
    $this->writeRows(4);
    $this->container->get('database')->delete('audit_chain_log')
      ->condition('id', 2)
      ->execute();

    $exporter = \Drupal::service('audit_chain.evidence_exporter');
    $run = $exporter->exportTo($this->destination());
    $this->assertTrue($run['ok']);
    $this->assertSame(3, $run['delivered']);

    $actual = (string) file_get_contents(str_replace('file://', '', $this->destination()));
    $this->assertSame($this->ndjsonForIds([1, 3, 4]), $actual);
  }

  /**
   * Channel filtering keeps partitions separate.
   */
  public function testChannelPartitionFilter(): void {
    $this->writeRows(2, 'personnel');
    $this->writeRows(3, 'finance');

    \Drupal::service('audit_chain.evidence_exporter')
      ->exportTo($this->destination(), NULL, 'finance');

    $rows = $this->exportedRows();
    $this->assertCount(3, $rows);
    foreach ($rows as $row) {
      $this->assertSame('finance', $row['channel'],
        'A channel-filtered export must contain only that partition.');
    }
  }

  /**
   * A failed delivery leaves the checkpoint so the next run retries.
   */
  public function testDestinationOutageLeavesCheckpointForRetry(): void {
    $this->writeRows(2);
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    // An unwritable destination: a directory that does not exist.
    $bad = 'file://' . $this->siteDirectory . '/no/such/dir/out.ndjson';
    $run = $exporter->exportTo($bad);
    $this->assertFalse($run['ok'], 'A destination outage must fail the run.');

    // Recovery: the same logical export against a healthy destination
    // delivers everything — nothing was lost to a moved checkpoint.
    $run = $exporter->exportTo($this->destination());
    $this->assertSame(2, $run['delivered'],
      'Recovery after an outage must deliver from the untouched checkpoint.');
  }

  /**
   * At-least-once: a rolled-back checkpoint re-delivers, never skips.
   */
  public function testDuplicateDeliveryIsOverlapNeverGap(): void {
    $this->writeRows(3);
    $exporter = \Drupal::service('audit_chain.evidence_exporter');
    $exporter->exportTo($this->destination());

    // Simulate delivered-but-uncheckpointed: force the checkpoint back. The
    // exporter stores per-destination checkpoints under a deterministic key.
    $state = \Drupal::state();
    $key = 'audit_chain.export_checkpoint.' . sha1($this->destination());
    $checkpoint = $state->get($key);
    $this->assertIsArray($checkpoint, 'Sanity: the checkpoint exists.');
    $state->set($key, ['last_id' => 1] + $checkpoint);

    $run = $exporter->exportTo($this->destination());
    $this->assertSame(2, $run['delivered'],
      'A rolled-back checkpoint must re-deliver the overlap (at-least-once), never skip.');
    $this->assertCount(5, $this->exportedRows(),
      'The destination holds the original three plus the two re-delivered rows.');
  }

  /**
   * A batch limit exports in resumable slices with the remainder reported.
   */
  public function testBatchLimitIsResumable(): void {
    $this->writeRows(5);
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    $run = $exporter->exportTo($this->destination(), NULL, NULL, 2);
    $this->assertSame(2, $run['delivered']);
    $this->assertSame(3, $run['remaining'],
      'A limited run must report how many rows it did NOT cover.');

    $exporter->exportTo($this->destination(), NULL, NULL, 2);
    $run = $exporter->exportTo($this->destination(), NULL, NULL, 2);
    $this->assertSame(1, $run['delivered']);
    $this->assertSame(0, $run['remaining']);
    $this->assertCount(5, $this->exportedRows(),
      'Successive limited runs must cover the whole backlog exactly once.');
  }

  /**
   * An HTTP destination receives the batch as one NDJSON POST.
   */
  public function testHttpDestinationDelivery(): void {
    $this->writeRows(2);
    $history = [];
    $mock = new MockHandler([new Response(200)]);
    $stack = HandlerStack::create($mock);
    $stack->push(Middleware::history($history));
    $this->container->set('http_client', new Client(['handler' => $stack]));

    $run = \Drupal::service('audit_chain.evidence_exporter')
      ->exportTo('https://evidence.example.test/ingest');

    $this->assertTrue($run['ok']);
    $this->assertSame(2, $run['delivered']);
    $this->assertCount(1, $history, 'The batch is delivered as a single request.');
    $request = $history[0]['request'];
    $this->assertSame('POST', $request->getMethod());
    $body = (string) $request->getBody();
    $lines = array_values(array_filter(explode("\n", $body)));
    $this->assertCount(2, $lines);
    $first = json_decode($lines[0], TRUE);
    $this->assertSame(1, $first['contract_version']);
    $this->assertStringNotContainsString('metadata-payload', $body,
      'The HTTP body is data-minimized like the file export.');
  }

  /**
   * A non-2xx HTTP response fails the run and leaves the checkpoint.
   */
  public function testHttpDestinationFailureLeavesCheckpoint(): void {
    $this->writeRows(2);
    $mock = new MockHandler([
      new Response(500),
      new Response(200),
    ]);
    $this->container->set('http_client', new Client(['handler' => HandlerStack::create($mock)]));
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    $run = $exporter->exportTo('https://evidence.example.test/ingest');
    $this->assertFalse($run['ok'], 'A non-2xx response must fail the run.');

    $run = $exporter->exportTo('https://evidence.example.test/ingest');
    $this->assertSame(2, $run['delivered'],
      'The retry must deliver everything from the untouched checkpoint.');
  }

  /**
   * Plain-HTTP destinations are refused except on loopback.
   */
  public function testInsecureHttpDestinationRefused(): void {
    $this->writeRows(1);
    $history = [];
    $stack = HandlerStack::create(new MockHandler([new Response(200), new Response(200)]));
    $stack->push(Middleware::history($history));
    $this->container->set('http_client', new Client(['handler' => $stack]));
    $exporter = \Drupal::service('audit_chain.evidence_exporter');

    $offHost = 'http://collector.example.test/ingest';
    $loopback = 'http://127.0.0.1:8125/ingest';
    // Same helper the settings form uses; a drift here is a deny-path miss.
    $this->assertFalse(EvidenceExporter::isLoopbackDestination($offHost));
    $this->assertTrue(EvidenceExporter::isLoopbackDestination($loopback));

    $run = $exporter->exportTo($offHost);
    $this->assertFalse($run['ok'], 'Evidence must not travel plain HTTP off-host.');
    $this->assertSame('insecure_destination', $run['reason']);
    $this->assertCount(0, $history, 'The refused batch is never sent.');

    $run = $exporter->exportTo($loopback);
    $this->assertTrue($run['ok'], 'Loopback HTTP (an on-host collector) stays allowed.');
  }

  /**
   * Persisted checkpoints and their labels never carry destination secrets.
   */
  public function testCheckpointCarriesNoDestinationSecrets(): void {
    $this->writeRows(1);
    $this->container->set('http_client', new Client([
      'handler' => HandlerStack::create(new MockHandler([new Response(200)])),
    ]));
    $destination = 'https://collector.example.test/ingest?token=sekret-value';

    $run = \Drupal::service('audit_chain.evidence_exporter')->exportTo($destination);
    $this->assertTrue($run['ok']);

    $key = 'audit_chain.export_checkpoint.' . sha1($destination);
    $checkpoint = \Drupal::state()->get($key);
    $this->assertIsArray($checkpoint, 'The checkpoint still keys on the full destination.');
    $stored = json_encode($checkpoint);
    $this->assertStringNotContainsString('sekret-value', $stored,
      'Credentials embedded in an ingest URL must never be persisted in state.');
    $this->assertStringContainsString('collector.example.test', $stored,
      'The stored label still identifies the destination for operators.');
  }

  /**
   * A failing scheduled verification blocks export.
   */
  public function testFailingVerificationBlocksExport(): void {
    $this->writeRows(1);
    \Drupal::state()->set('audit_chain.scheduled_verification', [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => FALSE,
      'reason' => 'tampered',
    ]);

    $run = \Drupal::service('audit_chain.evidence_exporter')->exportTo($this->destination());
    $this->assertFalse($run['ok'],
      'Unverified evidence must never be presented as verified: export refuses while verification fails.');
    $this->assertSame('verification_failing', $run['reason']);
    $this->assertCount(0, $this->exportedRows());
  }

  /**
   * Cron exports new rows when an export destination is configured.
   */
  public function testCronExportsWhenConfigured(): void {
    $this->writeRows(2);
    $this->config('audit_chain.settings')
      ->set('export_enabled', TRUE)
      ->set('export_destination', $this->destination())
      ->save();

    \Drupal::moduleHandler()->invoke('audit_chain', 'cron');
    $this->assertCount(2, $this->exportedRows(),
      'Cron must push new rows to the configured destination.');
  }

}
