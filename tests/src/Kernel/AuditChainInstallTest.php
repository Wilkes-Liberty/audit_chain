<?php

declare(strict_types=1);

namespace Drupal\Tests\audit_chain\Kernel;

use Drupal\Core\Config\MemoryStorage;
use Drupal\KernelTests\KernelTestBase;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Exercises audit writes between module installation and entity import.
 */
#[Group('audit_chain')]
#[RunTestsInSeparateProcesses]
final class AuditChainInstallTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'key',
    'encrypt',
    'encrypt_test',
    'audit_chain',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installSchema('audit_chain', [
      'audit_chain_mutex',
      'audit_chain_log',
      'audit_chain_recovery',
      'audit_chain_checkpoint',
      'audit_chain_witness_receipt',
    ]);
    $this->installConfig(['audit_chain']);
    $this->config('audit_chain.settings')
      ->set('hash_key', 'signing')
      ->set('encryption_profile', 'audit')
      ->save();
    $this->container->get('module_handler')->loadInclude('audit_chain', 'install');
  }

  /**
   * The first append is signed and encrypted before regular entity sync.
   */
  public function testFirstWrite(): void {
    $source = $this->syncSource();
    $this->assertFirstWrite($source);
    $this->assertTrue($this->config('key.key.unrelated')->isNew());
    $source->write('key.key.signing', ['label' => 'replacement'] + $source->read('key.key.signing'));
    _audit_chain_install_key_dependencies();
    $this->assertSame('signing', $this->config('key.key.signing')->get('label'));
  }

  /**
   * A zero string names a real signing key and encryption profile.
   */
  public function testZeroIds(): void {
    $source = $this->syncSource();
    $source->write('key.key.0', ['id' => '0'] + $source->read('key.key.signing'));
    $source->write('encrypt.profile.0', ['id' => '0'] + $source->read('encrypt.profile.audit'));
    $this->config('audit_chain.settings')
      ->set('hash_key', '0')
      ->set('encryption_profile', '0')
      ->save();
    $this->assertFirstWrite($source, '0', '0');
  }

  /**
   * The signing key may need the encryption profile to load its value.
   */
  public function testDependentSigningKey(): void {
    $source = $this->syncSource();
    $source->write('key.key.signing', [
      'dependencies' => ['config' => ['encrypt.profile.audit']],
    ] + $source->read('key.key.signing'));
    $this->assertFirstWrite($source);
  }

  /**
   * A cycle leaves all three entities pending for core to handle.
   */
  public function testDependencyCycle(): void {
    $source = $this->syncSource();
    $source->write('key.key.signing', [
      'dependencies' => ['config' => ['encrypt.profile.audit']],
    ] + $source->read('key.key.signing'));
    $source->write('key.key.cipher', [
      'dependencies' => ['config' => ['key.key.signing']],
    ] + $source->read('key.key.cipher'));
    $this->container->get('config.installer')->setSourceStorage($source);
    _audit_chain_install_key_dependencies();
    $this->assertTrue($this->config('key.key.signing')->isNew());
    $this->assertTrue($this->config('key.key.cipher')->isNew());
    $this->assertTrue($this->config('encrypt.profile.audit')->isNew());
  }

  /**
   * Checks the first stored event and verifies the chain after installation.
   */
  private function assertFirstWrite(MemoryStorage $source, string $key = 'signing', string $profile = 'audit'): void {
    $this->container->get('config.installer')->setSourceStorage($source);
    $GLOBALS['install_state'] = ['installation_finished' => FALSE];
    try {
      audit_chain_install(TRUE);
    }
    finally {
      unset($GLOBALS['install_state']);
    }
    $chain = $this->container->get('audit_chain.logger');
    $chain->logKeyed('test', 'installed', ['stage' => 'setup']);
    $row = $this->container->get('database')
      ->query('SELECT key_id, encryption_profile, metadata FROM {audit_chain_log}')
      ->fetchObject();
    $this->assertIsObject($row);
    $this->assertSame($key, $row->key_id);
    $this->assertSame($profile, $row->encryption_profile);
    $this->assertSame(['stage' => 'setup'], $chain->decodeMetadata($row->metadata, $profile));
    $this->assertTrue($chain->verify()['ok']);
  }

  /**
   * A normal configuration import leaves key handling to core.
   */
  public function testExistingSite(): void {
    $this->container->get('config.installer')->setSourceStorage($this->syncSource());
    audit_chain_install(TRUE);
    $this->assertTrue($this->config('key.key.signing')->isNew());
    $this->assertTrue($this->config('encrypt.profile.audit')->isNew());
  }

  /**
   * Missing source or providers do not create unusable entities.
   */
  public function testMissingProviders(): void {
    _audit_chain_install_key_dependencies();
    $this->assertTrue($this->config('key.key.signing')->isNew());
    $source = $this->syncSource();
    $source->write('key.key.signing', ['key_provider' => 'unavailable'] + $source->read('key.key.signing'));
    $source->write('encrypt.profile.audit', ['encryption_method' => 'unavailable'] + $source->read('encrypt.profile.audit'));
    $this->container->get('config.installer')->setSourceStorage($source);
    _audit_chain_install_key_dependencies();
    $this->assertTrue($this->config('key.key.signing')->isNew());
    $this->assertTrue($this->config('key.key.cipher')->isNew());
    $this->assertTrue($this->config('encrypt.profile.audit')->isNew());
  }

  /**
   * Builds an import source with synthetic test keys.
   */
  private function syncSource(): MemoryStorage {
    $source = new MemoryStorage();
    foreach (['signing', 'cipher', 'unrelated'] as $id) {
      $source->write("key.key.$id", [
        'id' => $id,
        'label' => $id,
        'key_type' => $id === 'cipher' ? 'encryption' : 'authentication',
        'key_type_settings' => $id === 'cipher' ? ['key_size' => '128'] : [],
        'key_provider' => 'config',
        'key_provider_settings' => ['key_value' => bin2hex(random_bytes(8))],
      ]);
    }
    $source->write('encrypt.profile.audit', [
      'id' => 'audit',
      'label' => 'audit',
      'encryption_method' => 'test_encryption_method',
      'encryption_key' => 'cipher',
      'dependencies' => [
        'config' => ['key.key.cipher'],
        'module' => ['encrypt_test'],
      ],
    ]);
    return $source;
  }

}
