<?php

declare(strict_types=1);

namespace Drupal\audit_chain\Hook;

use Drupal\audit_chain\EvidenceExporter;
use Drupal\audit_chain\ScheduledVerifier;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Routing\RouteMatchInterface;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Provides dashboard help, theming, and scheduled verification.
 */
final class AuditChainHooks {

  use StringTranslationTrait;

  /**
   * Constructs the hook handler.
   */
  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    #[Autowire(service: 'audit_chain.scheduled_verifier')]
    private readonly ScheduledVerifier $verifier,
    #[Autowire(service: 'audit_chain.evidence_exporter')]
    private readonly EvidenceExporter $exporter,
  ) {}

  /**
   * Implements hook_help().
   */
  #[Hook('help')]
  public function help(string $route_name, RouteMatchInterface $route_match): string {
    switch ($route_name) {
      case 'help.page.audit_chain':
        return '<p>' . $this->t('Tamper-evident, hash-chained audit logging. Settings live at <a href=":settings">Configuration → System → Audit Chain</a>. Integrity and keyed-vs-unkeyed status are at <a href=":reports">Reports → Audit Chain</a>.', [
          ':settings' => Url::fromRoute('audit_chain.settings')->toString(),
          ':reports' => Url::fromRoute('audit_chain.dashboard')->toString(),
        ]) . '</p>';

      case 'audit_chain.dashboard':
        // Forensic home is this page, not dblog. stream_enabled uses the
        // audit_chain channel; excluding dblog from that stream is opt-in.
        return '<p>' . $this->t('Integrity and the keyed-vs-unkeyed split only — not a volume or channel dashboard. Metadata, IP addresses, user agents and entity labels are never shown. The integrity card reads the last scheduled verification; it does not re-walk the chain. A recorded gap lists its fork and lost range. Other metadata is not shown. This page is the forensic viewer; Recent log messages (dblog) is not. Streamed appends use the <code>audit_chain</code> logger channel unless the operator excludes Database Logging.') . '</p>';
    }
    return '';
  }

  /**
   * Implements hook_theme().
   */
  #[Hook('theme')]
  public function theme(): array {
    return [
      'audit_chain_dashboard' => [
        'variables' => [
          'chain' => [],
          'recovery' => NULL,
          'tiles' => [],
          'charts' => [],
          'quick_actions' => [],
          'windows' => [],
          'gaps' => [],
        ],
      ],
    ];
  }

  /**
   * Implements hook_cron().
   *
   * Verification runs before the evidence export deliberately: the export is
   * gated on the last recorded verification verdict, so ordering them this way
   * means a failure discovered on this very cron run already blocks the push.
   */
  #[Hook('cron')]
  public function cron(): void {
    $this->verifier->runIfDue();

    $config = $this->configFactory->get('audit_chain.settings');
    $destination = (string) $config->get('export_destination');
    if ($config->get('export_enabled') && $destination !== '') {
      $channel = (string) $config->get('export_channel');
      $this->exporter
        ->exportTo($destination, NULL, $channel === '' ? NULL : $channel);
    }
  }

}
