# Case File 6: coreburnd, a pointer that outlived its chunk

Unit six adds a new word to the scan report that none of the first
five used: *dangling*. Dax Oyelaran has seen the pattern described
plenty of times without ever having to pull it apart on a live
service. `FREE` does exactly what its name says -- it calls `free()`,
cleanly, on exactly the chunk it should. What it doesn't do is tell
the only variable that still remembers that chunk's address that the
memory isn't the profile's anymore.

`GREET` doesn't know that either. It just calls through the pointer
it was handed, the same as it always has. Nothing about that call
changed. What changed is what's sitting at the other end of it --
and the allocator will happily hand that exact same memory back out
to the very next same-size request that comes in, no questions
asked, no owner check, because there isn't one to make.

Four mitigations deep into this ladder now, and the newest one --
partial RELRO -- locks down ELF sections that were never in play
here to begin with. Dax writes the line everyone on this audit has
started writing by rote: *this protection doesn't apply to this bug
either.* The heap doesn't know what RELRO is. It never has.
