package ProFTPD::Tests::Modules::mod_geoip2;

use lib qw(t/lib);
use base qw(ProFTPD::TestSuite::Child);
use strict;

use File::Path qw(mkpath);
use File::Spec;
use IO::Handle;

use ProFTPD::TestSuite::FTP;
use ProFTPD::TestSuite::Utils qw(:auth :config :running :test :testsuite);

$| = 1;

my $order = 0;

my $TESTS = {
  geoip2_explicitly_allowed => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  geoip2_multi_allow_bug4188 => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  geoip2_engine_with_host => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  geoip2_policy_with_host => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

};

sub new {
  return shift()->SUPER::new(@_);
}

sub list_tests {
  return testsuite_get_runnable_tests($TESTS);
}

sub geoip2_explicitly_allowed {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'geoip2');

  my $geoip_asn_table = File::Spec->rel2abs("$ENV{GEOIP2_ASN_MMDB}");
  my $geoip_country_table = File::Spec->rel2abs("$ENV{GEOIP2_COUNTRY_MMDB}");

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'geoip2:20',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_geoip2.c' => [
        'GeoIPEngine on',
        "GeoIPLog $setup->{log_file}",
        "GeoIPTable $geoip_asn_table",
        "GeoIPTable $geoip_country_table",

        'GeoIPPolicy allow,deny',
        'GeoIPAllowFilter RegionCode TX',
        'GeoIPDenyFilter CountryCode US',
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->quit();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub geoip2_multi_allow_bug4188 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'geoip2');

  my $geoip_asn_table = File::Spec->rel2abs("$ENV{GEOIP2_ASN_MMDB}");
  my $geoip_country_table = File::Spec->rel2abs("$ENV{GEOIP2_COUNTRY_MMDB}");

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'geoip2:20',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_geoip2.c' => [
        'GeoIPEngine on',
        "GeoIPLog $setup->{log_file}",
        "GeoIPTable $geoip_asn_table",
        "GeoIPTable $geoip_country_table",

        'GeoIPPolicy deny,allow',
        'GeoIPAllowFilter RegionCode TX CountryCode US',
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      eval { ProFTPD::TestSuite::FTP->new('127.0.0.1', $port) };
      unless ($@) {
        die("Connect succeeded unexpectedly");
      }
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

# Checks that the settings of a name-based vhost are used, once a HOST command
# has selected that vhost.
sub geoip2_with_host {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'geoip2');

  my $geoip2_config = shift;

  my $geoip_asn_table = File::Spec->rel2abs("$ENV{GEOIP2_ASN_MMDB}");
  my $host = 'ftp.example.com';

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'event:10 geoip2:20',

    DefaultServer => 'off',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_geoip2.c' => $geoip2_config,
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  if (open(my $fh, ">> $setup->{config_file}")) {
    print $fh <<EOC;
<VirtualHost 127.0.0.1>
  Port $port
  ServerAlias $host

  AuthUserFile $setup->{auth_user_file}
  AuthGroupFile $setup->{auth_group_file}
  AuthOrder mod_auth_file.c

  <IfModule mod_geoip2.c>
    GeoIPEngine on
    GeoIPLog $setup->{log_file}
    GeoIPTable $geoip_asn_table

    # There is no country for 127.0.0.1.
    GeoIPPolicy deny,allow
    GeoIPAllowFilter CountryCode DE
  </IfModule>
</VirtualHost>
EOC
    unless (close($fh)) {
      die("Can't write $setup->{config_file}: $!");
    }

  } else {
    die("Can't open $setup->{config_file}: $!");
  }

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # The "server config" does not restrict this client.
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});
      $client->quit();

      $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      eval {
        $client->host($host);
        $client->login($setup->{user}, $setup->{passwd});
      };
      unless ($@) {
        die("Login succeeded unexpectedly");
      }
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub geoip2_engine_with_host {
  my $self = shift;

  my $geoip_asn_table = File::Spec->rel2abs("$ENV{GEOIP2_ASN_MMDB}");

  # Even though we set the engine to "off", we still need to provide
  # a GeoIPTable, since they are loaded at postparse time for all sessions.

  my $geoip_country_table = File::Spec->rel2abs("$ENV{GEOIP2_COUNTRY_MMDB}");
  my $geoip2_config = [
    'GeoIPEngine off',
    "GeoIPTable $geoip_country_table",
  ];

  geoip2_with_host($self, $geoip2_config);
}

sub geoip2_policy_with_host {
  my $self = shift;

  my $geoip_asn_table = File::Spec->rel2abs("$ENV{GEOIP2_ASN_MMDB}");
  my $geoip_country_table = File::Spec->rel2abs("$ENV{GEOIP2_COUNTRY_MMDB}");

  my $geoip2_config = [
    'GeoIPEngine on',
    "GeoIPTable $geoip_asn_table",
    "GeoIPTable $geoip_country_table",
    'GeoIPPolicy allow,deny',
  ];

  geoip2_with_host($self, $geoip2_config);
}

1;
