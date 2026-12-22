<?php

declare(strict_types=1);

namespace Drupal\audit_chain;

use Drupal\Core\Database\Connection;

/**
 * Ordered full-range reads of audit_chain_log that the primary key serves.
 *
 * Do not write these as orderBy('id', 'ASC') over a range. Drupal's pgsql
 * driver renders that ordering as "ASC NULLS FIRST", which the ascending
 * primary key cannot serve, so PostgreSQL seq-scans and sorts the whole
 * table. Closed id ranges with no ORDER BY are Index Scans on the primary
 * key. Each batch is then sorted in PHP: SQLite does not guarantee heap
 * order without ORDER BY, and relying on a storage engine's clustered
 * order would still be outside the SQL contract.
 *
 * @internal
 */
final class LogRowScan {

  /**
   * Rows per closed id range.
   *
   * Large enough that verify, seal and export stay a handful of queries
   * on a typical log, small enough that PHP's sort of one batch stays in
   * memory.
   */
  public const BATCH = 1000;

  /**
   * Yields matching log rows in ascending id order.
   *
   * @param \Drupal\Core\Database\Connection $database
   *   The connection.
   * @param list<string>|null $fields
   *   Columns to load; NULL loads every column. `id` is always included.
   * @param int $afterId
   *   Exclusive lower bound (id > $afterId).
   * @param int|null $throughId
   *   Inclusive upper bound, or NULL for the current head.
   * @param int|null $limit
   *   Stop after this many matching rows; NULL or 0 is unbounded.
   * @param callable|null $alter
   *   Extra conditions applied to both the next-id lookup and the range
   *   select. Receives the query aliased as `l`. NULL adds none.
   * @param int $batchSize
   *   Closed-range width; tests pass a small value so a handful of rows
   *   still crosses a batch boundary.
   * @param bool $forUpdate
   *   Lock each batch's rows (SELECT ... FOR UPDATE). The locks last until
   *   the caller's transaction ends, so a caller holding the append mutex
   *   keeps every row it read locked, as one unbounded FOR UPDATE did, but
   *   only one batch is ever buffered in memory.
   *
   * @return \Generator<int, object>
   *   Row objects in id order.
   */
  public static function inIdOrder(
    Connection $database,
    ?array $fields = NULL,
    int $afterId = 0,
    ?int $throughId = NULL,
    ?int $limit = NULL,
    ?callable $alter = NULL,
    int $batchSize = self::BATCH,
    bool $forUpdate = FALSE,
  ): \Generator {
    if ($batchSize < 1) {
      throw new \InvalidArgumentException('Batch size must be a positive row count.');
    }

    $head = LogRowLookup::lastId($database, $throughId);
    if ($head <= $afterId) {
      return;
    }

    $emitted = 0;
    $cursor = $afterId;
    while ($cursor < $head) {
      $fromId = self::nextId($database, $cursor, $head, $alter);
      if ($fromId === NULL) {
        return;
      }
      $toId = min($fromId + $batchSize - 1, $head);
      $query = $database->select('audit_chain_log', 'l');
      if ($fields === NULL) {
        $query->fields('l');
      }
      else {
        if (!in_array('id', $fields, TRUE)) {
          array_unshift($fields, 'id');
        }
        $query->fields('l', $fields);
      }
      $query->condition('l.id', $fromId, '>=');
      $query->condition('l.id', $toId, '<=');
      if ($alter !== NULL) {
        $alter($query);
      }
      if ($forUpdate) {
        $query->forUpdate();
      }
      // No orderBy(): the pgsql driver would add NULLS FIRST and force a
      // sort. The range is served by the primary key; PHP restores id
      // order so SQLite and MySQL match PostgreSQL.
      $batch = $query->execute()->fetchAll();
      usort($batch, static function (object $a, object $b): int {
        return (int) $a->id <=> (int) $b->id;
      });
      foreach ($batch as $row) {
        yield $row;
        $emitted++;
        if ($limit !== NULL && $limit > 0 && $emitted >= $limit) {
          return;
        }
      }
      $cursor = $toId;
    }
  }

  /**
   * Lowest matching id after $afterId, still at most $head.
   *
   * Extra conditions (a channel filter) ride on this MIN() so an empty
   * slice of the id space is skipped instead of scanned.
   */
  private static function nextId(Connection $database, int $afterId, int $head, ?callable $alter): ?int {
    $query = $database->select('audit_chain_log', 'l');
    $query->addExpression('MIN(l.id)', 'id');
    $query->condition('l.id', $afterId, '>');
    $query->condition('l.id', $head, '<=');
    if ($alter !== NULL) {
      $alter($query);
    }
    $id = $query->execute()->fetchField();
    return ($id === FALSE || $id === NULL) ? NULL : (int) $id;
  }

}
