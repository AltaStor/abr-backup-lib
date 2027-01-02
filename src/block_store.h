// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2, as a backup and a restore see it
//
#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "abr_backup.h"
#include "abr_block_format.h"
#include "block_codec.h"
#include "store_description.h"

namespace Abr
{
    // The hold an object is kept under by a storage that can keep one from being deleted
    struct BlockHold
    {
        ImmutabilityMode mode = ImmutabilityMode::NONE;

        int64_t until = 0; // the moment it ends, in seconds since 1970

        bool wanted() const { return mode != ImmutabilityMode::NONE; }

        // Whether an object under this hold is kept at least as strictly and as long as another hold asks
        bool covers(const BlockHold &other) const { return mode >= other.mode && until >= other.until; }
    };

    // What a store tells about a name without a read of the block
    struct BlockState
    {
        bool stored = false;

        BlockHold hold; // the hold the object is under, where the storage tells

        uint64_t size = 0; // size of the object

        // The SHA-256 of the object that the storage took when it received it, where it keeps one
        bool hasChecksum = false;
        uint8_t checksum[32] = {};

        // What the writer of the object said it was made with, where the storage keeps that beside the object
        bool hasEncoding = false;
        int level = 0;
        uint32_t encoding = 0;
    };

    // A block as a pass over a store meets it
    struct BlockEntry
    {
        BlockName name = {};

        uint64_t size = 0; // size of the object

        // When the storage got the block, or when it was hidden, in seconds since 1970 by the clock of the storage
        int64_t time = 0;
    };

    // Takes the blocks of a pass, one call at a time. A pass ends early when it returns false.
    using BlockVisitor = std::function<bool(const BlockEntry &)>;

    // Tells whether an object is the block of a name, with the reason when it is not. Several threads call it at once.
    using BlockCheck = std::function<bool(const BlockName &, const std::vector<uint8_t> &, std::string &)>;

    enum class BlockWrite {
        WRITTEN,       // the store took the object
        ALREADY_STORED // the name was stored, and the store is as it was
    };

    //
    // The blocks of one store. A name is all it takes to find a block, so the calls share no state, and any number of
    // threads may make them at a time.
    //
    class IBlockStore
    {
    public:
        virtual ~IBlockStore() = default;

        // Reads the description of the store as it is stored, unchecked
        virtual bool readDescription(StoreDescription &description, std::string &error) = 0;

        // The counter of the store, which is 0 for a store that has none yet
        virtual bool readCounter(uint64_t &counter, std::string &error) = 0;

        // Whether every block of the store is known to be the block of its name. A backup reuses such a block as it
        // is; in another store it first compares what the storage keeps of the object with its own.
        virtual bool holdsCheckedBlocks() const = 0;

        // Tells whether a name is stored. A hidden block is not.
        virtual bool ask(const BlockName &name, BlockState &state, std::string &error) = 0;

        // Stores the object of a block under its name, unless the name is stored
        virtual bool put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                         std::string &error) = 0;

        // Stores the object of a block under a name that is stored already, for a stored object that turned out not
        // to be the block. Where the storage keeps versions, the object lands on top and the stored one stays.
        // A store of checked blocks has nothing to put right and refuses.
        virtual bool putOver(const BlockName &, const void *, size_t, std::string &error)
        {
            error = "a block of this store is not written again";
            return false;
        }

        // Makes every block that was put so far last through a crash. Until then another writer may not see them yet.
        virtual bool flush(std::string &) { return true; }

        // Reads the object of a name. found is false for a name that is not stored, which is no failure.
        // An object longer than maxLength is no block of the store and fails the call.
        virtual bool get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                         std::string &error) = 0;

        // Gives the older versions of a name to the caller, the newest of them first, until it takes one.
        // For a reader that found the newest version missing or not to be the block of its name: where the storage
        // keeps versions, a write to a stored name puts a version on top and the one before it stays.
        // found tells whether a version was taken. A storage without versions has none to give.
        virtual bool getOlder(const BlockName &, size_t, const std::function<bool(const std::vector<uint8_t> &)> &,
                              bool &found, std::string &)
        {
            found = false;
            return true;
        }

        // Has the blocks that are put from now on held, each from the moment it is stored.
        // A store that can hold nothing refuses.
        virtual bool holdNewBlocks(const BlockHold &, std::string &error)
        {
            error = "this storage holds no block against deletion";
            return false;
        }

        // Has a stored block held at least as strictly and as long as asked. A hold is only ever moved forward, since
        // other backups rely on the block as well. A name that is not stored fails.
        virtual bool holdBlock(const BlockName &, const BlockHold &, std::string &error)
        {
            error = "this storage holds no block against deletion";
            return false;
        }

        //
        // What only the owner of a store does: the passes over it, and the removal of blocks in two steps.
        // A store that a writer has for its session refuses these calls.
        //

        // Visits every stored block, in no order that is promised. Hidden blocks are left out.
        virtual bool listBlocks(const BlockVisitor &, std::string &error) { return notForThisStore(error); }

        // Visits every hidden block, with the time it was hidden at
        virtual bool listHidden(const BlockVisitor &, std::string &error) { return notForThisStore(error); }

        // Hides a stored block: a writer finds it no longer, and it can be put back. A name that is not stored stays
        // so; a bucket with versions may keep a mark of the call, which goes with a purge of the name.
        virtual bool hide(const BlockName &, std::string &error) { return notForThisStore(error); }

        // Puts a hidden block back. back is false when there was nothing to put back: the name is stored again, or
        // no hidden block has it.
        virtual bool putBack(const BlockName &, bool &, std::string &error) { return notForThisStore(error); }

        // Deletes a hidden block for good. gone is false for a block that is left as it is: one that the storage
        // keeps under a lock, which held tells, and one whose name is stored again.
        virtual bool purge(const BlockName &, bool &, bool &, std::string &error) { return notForThisStore(error); }

        // Notes beside the blocks that the block of a name turned out to be damaged, and takes the note back.
        // A damaged block is hidden as well, and whoever puts hidden blocks back leaves it where it is.
        virtual bool noteDamaged(const BlockName &, bool, std::string &error) { return notForThisStore(error); }

        // Visits the names that are noted as damaged
        virtual bool listDamaged(const std::function<bool(const BlockName &)> &, std::string &error)
        {
            return notForThisStore(error);
        }

        // Takes the blocks that a writer left in the folder .blocks of its session into the store. Each is given to
        // check first, which tells whether an object is the block of its name, and none goes in if one fails.
        // A store that every writer writes into has nothing to take.
        virtual bool acceptFrom(const std::string &, size_t, uint32_t, const BlockCheck &, AcceptedBlocks &result,
                                std::string &)
        {
            result = AcceptedBlocks();
            return true;
        }

        // Makes the newest version of a name that check takes for the block the current one again, by deleting what
        // was put on top of it. restored is false when no version is the block, or when one on top is held under
        // a lock, which held tells. A storage without versions has nothing to go back to.
        virtual bool restoreOlder(const BlockName &, size_t, const std::function<bool(const std::vector<uint8_t> &)> &,
                                  bool &restored, bool &held, std::string &)
        {
            restored = false;
            held = false;
            return true;
        }

        // Adds one to the counter of the store, which tells writers that blocks are being hidden
        virtual bool raiseCounter(uint64_t &, std::string &error) { return notForThisStore(error); }

        // Removes the unfinished files that writers left in the store before a moment, which a writer that is
        // killed cannot do itself. removed gets their number.
        virtual bool removeLeftovers(int64_t, uint64_t &removed, std::string &)
        {
            removed = 0;
            return true;
        }

    protected:
        static bool notForThisStore(std::string &error)
        {
            error = "only the owner of a block store goes over its blocks and removes them";
            return false;
        }
    };

    // Whether a path may name a folder inside of a repository: parts joined with '/', none of them empty, a step up
    // or a step nowhere, and none with a backslash or a control character
    bool isRepositoryPath(const std::string &path);

    // The folder whose backups may name a store: the one that holds the folder .blocks the store lies in.
    // Empty for a store at the top of the repository. False for a store that lies in no folder .blocks.
    bool storeScope(const std::string &store, std::string &scope);

    // The number a counter file holds: decimal digits and one line feed. False for anything else.
    bool parseStoreCounter(const uint8_t *text, size_t length, uint64_t &counter);

    // Reads the description of a store and checks it: that this version reads it, and that the store is the one
    // its folder is named after. storePath is the folder of the store.
    bool readStoreInfo(IBlockStore &store, const std::string &storePath, StoreDescription &description,
                       StoreInfo &info, std::string &error);
}
