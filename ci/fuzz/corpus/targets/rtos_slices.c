#include "corpus.h"

struct slice_node {
    struct slice_node *next;
    struct slice_node *prev;
    uint32_t value;
};

struct slice_block {
    uint16_t size;
    uint8_t used;
    uint8_t tag;
};

struct slice_ring {
    uint32_t items[8];
    uint8_t head;
    uint8_t tail;
    uint8_t count;
};

static FUZZ_NOINLINE void slice_list_init(struct slice_node *head) {
    head->next = head;
    head->prev = head;
    head->value = 0u;
}

static FUZZ_NOINLINE void slice_list_insert_after(
    struct slice_node *anchor, struct slice_node *node
) {
    node->next = anchor->next;
    node->prev = anchor;
    anchor->next->prev = node;
    anchor->next = node;
}

static FUZZ_NOINLINE void slice_list_remove(struct slice_node *node) {
    node->next->prev = node->prev;
    node->prev->next = node->next;
    node->next = node;
    node->prev = node;
}

static FUZZ_NOINLINE uint32_t slice_list_walk(const struct slice_node *head) {
    uint32_t sum = 0u;
    const struct slice_node *cur = head->next;
    for (size_t i = 0; i < 8u && cur != head; i++) {
        sum = (sum * 13u) + cur->value;
        cur = cur->next;
    }
    return sum;
}

static FUZZ_NOINLINE int slice_pool_alloc(
    struct slice_block *blocks, size_t count, uint16_t want, uint8_t tag
) {
    for (size_t i = 0; i < count; i++) {
        if (!blocks[i].used && blocks[i].size >= want) {
            blocks[i].used = 1u;
            blocks[i].tag = tag;
            return (int)i;
        }
    }
    return -1;
}

static FUZZ_NOINLINE void slice_pool_free(struct slice_block *blocks, size_t count, int idx) {
    if (idx >= 0 && (size_t)idx < count) {
        blocks[idx].used = 0u;
        blocks[idx].tag = 0u;
    }
}

static FUZZ_NOINLINE uint32_t slice_ring_push(struct slice_ring *ring, uint32_t val) {
    if (ring->count >= 8u) {
        return 0u;
    }
    ring->items[ring->tail] = val;
    ring->tail = (uint8_t)((ring->tail + 1u) & 7u);
    ring->count++;
    return 1u;
}

static FUZZ_NOINLINE uint32_t slice_ring_pop(struct slice_ring *ring) {
    if (ring->count == 0u) {
        return 0u;
    }
    uint32_t val = ring->items[ring->head];
    ring->head = (uint8_t)((ring->head + 1u) & 7u);
    ring->count--;
    return val;
}

uint32_t fuzz_rtos_slices_entry(const uint8_t *buf, size_t len) {
    struct slice_node head;
    struct slice_node nodes[4];
    struct slice_block blocks[4];
    struct slice_ring ring;

    slice_list_init(&head);
    for (size_t i = 0; i < 4u; i++) {
        nodes[i].value = (len > i ? (uint32_t)buf[i] : (uint32_t)(i + 1u));
        slice_list_insert_after(&head, &nodes[i]);
        blocks[i].size = (uint16_t)((i + 1u) * 16u);
        blocks[i].used = 0u;
        blocks[i].tag = 0u;
    }
    if (len > 0 && (buf[0] & 1u) != 0u) {
        slice_list_remove(&nodes[buf[0] & 3u]);
    }
    uint32_t acc = slice_list_walk(&head);

    int slot = slice_pool_alloc(blocks, 4u, (uint16_t)((len & 3u) * 16u + 8u), 7u);
    ring.head = 0u;
    ring.tail = 0u;
    ring.count = 0u;
    for (size_t i = 0; i < len && i < 6u; i++) {
        slice_ring_push(&ring, (uint32_t)buf[i] ^ acc);
    }
    while (ring.count > 0u) {
        acc ^= slice_ring_pop(&ring);
    }
    slice_pool_free(blocks, 4u, slot);
    return acc;
}
