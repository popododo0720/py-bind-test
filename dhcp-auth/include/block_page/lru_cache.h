#pragma once

#include <list>
#include <unordered_map>
#include <optional>
#include <utility>

template <typename Key, typename Value>
class LRUCache {
public:
    explicit LRUCache(size_t max_size) : max_size_(max_size) {}

    void put(const Key& key, const Value& value) {
        auto it = cache_items_map_.find(key);
        if (it != cache_items_map_.end()) {
            // Key already exists, update value and move to front
            it->second.second = value;
            cache_items_list_.splice(cache_items_list_.begin(), cache_items_list_, it->second.first);
            return;
        }

        // Key does not exist, insert new item
        if (cache_items_map_.size() == max_size_) {
            // Cache is full, evict the least recently used item
            Key last_key = cache_items_list_.back();
            cache_items_list_.pop_back();
            cache_items_map_.erase(last_key);
        }

        // Add new item to the front
        cache_items_list_.push_front(key);
        cache_items_map_[key] = {cache_items_list_.begin(), value};
    }

    std::optional<Value> get(const Key& key) {
        auto it = cache_items_map_.find(key);
        if (it == cache_items_map_.end()) {
            return std::nullopt;
        }

        // Move the accessed item to the front of the list
        cache_items_list_.splice(cache_items_list_.begin(), cache_items_list_, it->second.first);
        return it->second.second;
    }

private:
    using ListIterator = typename std::list<Key>::iterator;
    using CacheItem = std::pair<ListIterator, Value>;

    std::list<Key> cache_items_list_;
    std::unordered_map<Key, CacheItem> cache_items_map_;
    size_t max_size_;
};

