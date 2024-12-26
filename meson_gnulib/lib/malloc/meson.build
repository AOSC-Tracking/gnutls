src = [
  '../../../gnulib/lib/malloc/dynarray-skeleton.c',
  '../../../gnulib/lib/malloc/dynarray_emplace_enlarge.c',
  '../../../gnulib/lib/malloc/dynarray_resize_clear.c',
  '../../../gnulib/lib/malloc/scratch_buffer_grow.c',
  '../../../gnulib/lib/malloc/scratch_buffer_grow_preserve.c',
  '../../../gnulib/lib/malloc/dynarray_finalize.c',
  '../../../gnulib/lib/malloc/dynarray_at_failure.c',
  '../../../gnulib/lib/malloc/dynarray_resize.c',
  '../../../gnulib/lib/malloc/scratch_buffer_set_array_size.c',
]

malloc = library('malloc', src, include_directories : incdirs)
malloc_dep = declare_dependency(include_directories : incdirs,
  link_with : malloc)
