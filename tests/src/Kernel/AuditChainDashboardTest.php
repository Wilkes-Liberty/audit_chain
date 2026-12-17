<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\audit_chain\Controller\AuditChainDashboardController;
use Drupal\audit_chain\ScheduledVerifier;
use Drupal\Core\Session\AnonymousUserSession;
use Drupal\Core\Url;
use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\user\Traits\UserCreationTrait;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Kernel tests for the reports dashboard controller.
 *
 * @coversDefaultClass \Drupal\audit_chain\Controller\AuditChainDashboardController
 *
 * @group audit_chain
 *
 * @runTestsInSeparateProcesses
 */
#[CoversClass(AuditChainDashboardController::class)]
#[Group('audit_chain')]
#[RunTestsInSeparateProcesses]
final class AuditChainDashboardTest extends KernelTestBase {

  use AuditChainSchemaTrait;
  use RuntimeRequirementsTrait;
  use UserCreationTrait;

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
    $this->installEntitySchema('user');
    $this->installSchema('user', ['users_data']);
    $this->installConfig(['system', 'user', 'audit_chain']);
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * Asserts status-report and dashboard copy match the shared snapshot.
   *
   * @param int $rows
   *   Expected live audit_chain_log row count.
   */
  private function assertStatusReportRowCountMatchesDashboard(int $rows): void {
    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $requirements = $this->runtimeRequirements();
    $snapshot = $this->container->get('audit_chain.metrics')->snapshot(
      fn (int $time): string => $this->container->get('date.formatter')
        ->format($time),
    );

    $this->assertArrayHasKey('audit_chain_scheduled_verification', $requirements);
    $description = (string) $requirements['audit_chain_scheduled_verification']['description'];
    $this->assertStringContainsString($rows . ' rows', $description);
    $this->assertSame($rows, $snapshot['rows']);
    $this->assertSame(
      (string) $snapshot['presented']['detail'],
      $build['#chain']['detail'],
    );
    $this->assertSame($build['#chain']['detail'], $description);
  }

  /**
   * Inserts a chain row with only the indexed columns the dashboard reads.
   */
  private function insertRow(string $channel, string $operation, string $keyId = ''): void {
    $this->container->get('database')->insert('audit_chain_log')->fields([
      'channel' => $channel,
      'timestamp' => \Drupal::time()->getRequestTime() - 60,
      'uid' => 1,
      'operation' => $operation,
      'key_id' => $keyId,
    ])->execute();
  }

  /**
   * The dashboard renders the integrity card and keyed-vs-unkeyed chart.
   *
   * @covers ::dashboard
   */
  public function testDashboardRendersIntegrityAndKeyedSplit(): void {
    $this->insertRow('personnel', 'field_read', 'hmac');
    $this->insertRow('mcp', 'tool_call', '');

    $request = Request::create('/admin/reports/audit-chain', 'GET', ['window' => '24h']);
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);

    $this->assertSame('audit_chain_dashboard', $build['#theme']);
    $this->assertCount(1, $build['#charts']);
    $this->assertStringContainsString('audit-chain-dashboard', $rendered);
    $this->assertSame(1, substr_count($rendered, 'audit-chain-chart-cell'));
    $this->assertStringContainsString('Hash chain', $rendered);
    $this->assertStringContainsString('Keyed vs unkeyed', $rendered);
    $this->assertStringNotContainsString('Volume', $rendered);
    $this->assertStringNotContainsString('By channel', $rendered);
    $this->assertStringNotContainsString('By operation', $rendered);
    $this->assertStringNotContainsString('No charting library found', $rendered);
    $this->assertStringNotContainsString('field_salary', $rendered);
    $this->assertStringContainsString('window=7d', $rendered);
    $this->assertStringContainsString('window=30d', $rendered);
  }

  /**
   * The post-activate successor card is pending, not a verification failure.
   *
   * @covers ::dashboard
   */
  public function testAwaitingVerificationDoesNotPrintVerificationFailed(): void {
    $this->container->get('state')->set(ScheduledVerifier::STATE_KEY, [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => FALSE,
      'reason' => 'tampered',
      'successor' => [
        'segment_ok' => FALSE,
        'historical_ok' => FALSE,
        'reason' => 'awaiting_verification',
        'segment_id' => '957345ba-a0c8-42d5-9dcb-92ba4430a820',
      ],
    ]);

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);

    $this->assertStringContainsString('Successor segment', $rendered);
    $this->assertStringContainsString('Awaiting verification', $rendered);
    $this->assertStringNotContainsString('Verification failed', $rendered);
    $this->assertStringContainsString('audit-chain-card--warn', $rendered);
  }

  /**
   * A disclosed historical fork with a healthy successor is a warning.
   *
   * @covers ::dashboard
   */
  public function testDocumentedHistoricalExceptionIsWarningNotFailed(): void {
    $this->config('audit_chain.settings')->set('verify_interval', 3600)->save();
    $this->container->get('state')->set(ScheduledVerifier::STATE_KEY, [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => FALSE,
      'reason' => 'tampered',
      'verdict' => [
        'ok' => FALSE,
        'reason' => 'tampered',
        'broken_at' => 11425,
      ],
      'successor' => [
        'segment_ok' => TRUE,
        'historical_ok' => FALSE,
        'reason' => NULL,
        'segment_id' => '957345ba-a0c8-42d5-9dcb-92ba4430a820',
        'historical_verdict' => [
          'ok' => FALSE,
          'reason' => 'tampered',
          'broken_at' => 11425,
        ],
      ],
    ]);

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);

    $this->assertSame('warn', $build['#chain']['state']);
    $this->assertSame('Historical exception', $build['#chain']['label']);
    $this->assertStringContainsString('11425', $build['#chain']['detail']);
    $this->assertStringContainsString('957345ba-a0c8-42d5-9dcb-92ba4430a820', $build['#chain']['detail']);
    $this->assertStringContainsString('historical_ok=false', $build['#chain']['detail']);
    $this->assertStringContainsString('segment_ok=true', $build['#chain']['detail']);
    $this->assertStringContainsString('documented preserved failure', $build['#chain']['detail']);
    $this->assertStringContainsString('audit-chain:verify', $build['#chain']['detail']);
    $this->assertStringContainsString('Historical exception', $rendered);
    $this->assertStringContainsString('audit-chain-card--warn', $rendered);
    $this->assertStringNotContainsString('Hash chain: Failed', $rendered);
  }

  /**
   * A failed card prints the stored run reason, not "unknown".
   *
   * @covers ::dashboard
   */
  public function testFailedCardShowsStoredRunReason(): void {
    $this->config('audit_chain.settings')->set('verify_interval', 3600)->save();
    $this->container->get('state')->set(ScheduledVerifier::STATE_KEY, [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => FALSE,
      'reason' => 'tampered',
      'verdict' => [
        'ok' => FALSE,
        'reason' => 'tampered',
        'broken_at' => 3,
      ],
    ]);

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);

    $this->assertSame('crit', $build['#chain']['state']);
    $this->assertSame('Failed', $build['#chain']['label']);
    $this->assertStringContainsString('tampered', $build['#chain']['detail']);
    $this->assertStringNotContainsString('unknown', $build['#chain']['detail']);
  }

  /**
   * Pending status-report copy uses the live row count, matching the dashboard.
   *
   * @covers ::dashboard
   */
  public function testPendingStatusReportUsesLiveRowCount(): void {
    $this->insertRow('personnel', 'field_read', 'hmac');
    $this->insertRow('mcp', 'tool_call', '');
    $this->insertRow('personnel', 'field_update', 'hmac');
    $this->config('audit_chain.settings')->set('verify_interval', 3600)->save();
    $this->container->get('state')->delete(ScheduledVerifier::STATE_KEY);

    $this->assertStatusReportRowCountMatchesDashboard(3);
  }

  /**
   * Passing status-report copy uses the live row count, matching the dashboard.
   *
   * @covers ::dashboard
   */
  public function testPassingStatusReportUsesLiveRowCount(): void {
    $this->insertRow('personnel', 'field_read', 'hmac');
    $this->insertRow('mcp', 'tool_call', '');
    $this->insertRow('personnel', 'field_update', 'hmac');
    $this->config('audit_chain.settings')->set('verify_interval', 3600)->save();
    $this->container->get('state')->set(ScheduledVerifier::STATE_KEY, [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => TRUE,
      'reason' => NULL,
    ]);

    $this->assertStatusReportRowCountMatchesDashboard(3);
  }

  /**
   * A missing signing key under the assurance profile has its own card.
   *
   * The generic failed card interpolates the stored machine key. This
   * reason is a first-class classified state, so the dashboard and status
   * report must show operator copy instead.
   *
   * @covers ::dashboard
   */
  public function testKeyedVerificationUnavailableHasItsOwnCard(): void {
    $this->config('audit_chain.settings')
      ->set('verify_interval', 3600)
      ->set('verify_require_keyed', TRUE)
      ->save();
    $this->container->get('state')->set(ScheduledVerifier::STATE_KEY, [
      'time' => \Drupal::time()->getRequestTime(),
      'ok' => FALSE,
      'reason' => ScheduledVerifier::REASON_KEY_REQUIRED,
    ]);

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $requirements = $this->runtimeRequirements();

    $this->assertSame('crit', $build['#chain']['state']);
    $this->assertSame('Keyed verification unavailable', $build['#chain']['label']);
    $this->assertStringContainsString(
      'assurance profile requires a signing key',
      $build['#chain']['detail'],
    );
    $this->assertStringNotContainsString(
      'keyed_verification_unavailable',
      $build['#chain']['detail'],
    );
    $this->assertStringNotContainsString('Failed', $build['#chain']['label']);
    $this->assertArrayHasKey('audit_chain_scheduled_verification', $requirements);
    $this->assertSame(
      $this->requirementSeverity('crit'),
      $requirements['audit_chain_scheduled_verification']['severity'],
    );
    $this->assertStringContainsString(
      'Keyed verification unavailable',
      (string) $requirements['audit_chain_scheduled_verification']['value'],
    );
    $this->assertSame(
      $build['#chain']['detail'],
      (string) $requirements['audit_chain_scheduled_verification']['description'],
    );
  }

  /**
   * The keyed-assurance card with no interval matches the status report.
   *
   * @covers ::dashboard
   */
  public function testAssuranceProfileWithoutScheduleMatchesStatusReport(): void {
    $this->config('audit_chain.settings')
      ->set('verify_require_keyed', TRUE)
      ->set('verify_interval', 0)
      ->save();

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $requirements = $this->runtimeRequirements();

    $this->assertSame('warn', $build['#chain']['state']);
    $this->assertSame(
      'Assurance profile enabled, but no verification schedule',
      $build['#chain']['label'],
    );
    $this->assertStringContainsString(
      'verify_require_keyed is on while verify_interval is 0',
      $build['#chain']['detail'],
    );
    $this->assertStringNotContainsString('Not scheduled', $build['#chain']['label']);
    $this->assertArrayHasKey('audit_chain_scheduled_verification', $requirements);
    $this->assertSame(
      $build['#chain']['label'],
      (string) $requirements['audit_chain_scheduled_verification']['value'],
    );
    $this->assertSame(
      $build['#chain']['detail'],
      (string) $requirements['audit_chain_scheduled_verification']['description'],
    );
  }

  /**
   * An unknown window query argument is ignored.
   *
   * @covers ::dashboard
   */
  public function testUnknownWindowQueryFallsBackToDefault(): void {
    $request = Request::create('/admin/reports/audit-chain', 'GET', ['window' => 'forever']);
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);

    // Unknown ?window= is ignored; the 24h toggle is the only active link.
    $active = array_values(array_filter(
      $build['#windows'],
      static fn(array $link): bool => $link['active'],
    ));
    $this->assertCount(1, $active);
    $this->assertStringContainsString('window=24h', $active[0]['url']);
  }

  /**
   * Empty series render the empty-state, not a Charts error.
   *
   * @covers ::dashboard
   */
  public function testEmptyDashboardShowsNoDataNotChartsError(): void {
    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);
    $this->assertStringContainsString('No data', $rendered);
    $this->assertStringNotContainsString('No charting library found', $rendered);
  }

  /**
   * The reports permission is restrict-access and not granted by default.
   *
   * @coversNothing
   */
  public function testReportsPermissionIsNotGrantedByDefault(): void {
    $this->assertFalse((new AnonymousUserSession())->hasPermission('view audit chain reports'));
    $account = $this->createUser(['view audit chain reports']);
    $this->assertTrue($account->hasPermission('view audit chain reports'));
    $definitions = $this->container->get('user.permissions')->getPermissions();
    $this->assertArrayHasKey('view audit chain reports', $definitions);
    $this->assertTrue(!empty($definitions['view audit chain reports']['restrict access']));
  }

  /**
   * Reports-only users do not receive a Settings href.
   *
   * @covers ::dashboard
   */
  public function testReportsOnlyUserDoesNotGetSettingsHref(): void {
    // setUpCurrentUser() creates uid 1 first so this account is not the
    // superuser, which would bypass the settings-route access check.
    $account = $this->setUpCurrentUser([], ['view audit chain reports']);
    $this->assertGreaterThan(1, (int) $account->id());
    $this->assertFalse($account->hasPermission('administer site configuration'));

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);

    $settingsUrl = Url::fromRoute('audit_chain.settings')->toString();
    $this->assertSame([], $build['#quick_actions']);
    $this->assertStringNotContainsString('Settings', $rendered);
    $this->assertStringNotContainsString($settingsUrl, $rendered);
  }

  /**
   * Settings-capable users receive the Settings href.
   *
   * @covers ::dashboard
   */
  public function testSettingsCapableUserGetsSettingsHref(): void {
    $account = $this->setUpCurrentUser([], [
      'view audit chain reports',
      'administer site configuration',
    ]);
    $this->assertGreaterThan(1, (int) $account->id());
    $this->assertTrue($account->hasPermission('administer site configuration'));

    $request = Request::create('/admin/reports/audit-chain');
    $controller = AuditChainDashboardController::create($this->container);
    $build = $controller->dashboard($request);
    $rendered = (string) $this->container->get('renderer')->renderRoot($build);
    $settingsUrl = Url::fromRoute('audit_chain.settings')->toString();

    $this->assertCount(1, $build['#quick_actions']);
    $this->assertSame('Settings', $build['#quick_actions'][0]['title']);
    $this->assertSame($settingsUrl, $build['#quick_actions'][0]['url']);
    $this->assertStringContainsString('Settings', $rendered);
    $this->assertStringContainsString($settingsUrl, $rendered);
  }

}
