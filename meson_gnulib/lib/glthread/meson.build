src = [
  '../../../gnulib/lib/glthread/lock.c',
  '../../../gnulib/lib/glthread/tls.c',
  '../../../gnulib/lib/glthread/threadlib.c',
  '../../../gnulib/lib/glthread/cond.c',
  '../../../gnulib/lib/glthread/thread.c',
]

glthread = library('glthread', src, include_directories : incdirs)
glthread_dep = declare_dependency(include_directories : incdirs,
  link_with : glthread)
