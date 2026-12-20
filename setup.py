from setuptools import setup, find_packages

import os
import sys
import glob
import fnmatch

HERE				= os.path.dirname( os.path.abspath( __file__ ))

__version__			= None
__version_info__		= None
exec( open( 'version.py', 'r' ).read() )

# The Modbus scripts use the optional pymodbus dependency, which requires Python 3.9.
console_scripts			= [
    'enip_server	= cpppo.server.enip.main:main',
    'enip_client	= cpppo.server.enip.client:main',
    'enip_get_attribute	= cpppo.server.enip.get_attribute:main',
]
if sys.version_info[0:2] >= (3,9):
    console_scripts	       += [
        'modbus_sim	= cpppo.bin.modbus_sim:main',
        'modbus_poll	= cpppo.bin.modbus_poll:main',
    ]

entry_points			= {
    'console_scripts': 		console_scripts,
}

# Build the install options.  By default, only support EtherNet/IP CIP via IP networking

install_requires		= open( os.path.join( HERE, "requirements.txt" )).readlines()
if sys.version_info[0:2] < (2,7):
    install_requires.append( "argparse" )
if sys.version_info[0:2] < (3,0):
    install_requires.append( "configparser" )
    install_requires.append( "ipaddress" )
tests_require			= open( os.path.join( HERE, "requirements-tests.txt" )).readlines()
options_require			= [
    'modbus',		# Modbus TCP/RTU via pymodbus
    'logix',		# Alt. Logix I/O via pylogix
    'serial',
    'dev',
    'timestamp',
]
extras_require			= {
    option: list(
        # Remove whitespace, elide blank lines and comments
        ''.join( r.split() )
        for r in open( os.path.join( HERE, "requirements-{}.txt".format( option ))).readlines()
        if r.strip() and not r.strip().startswith( '#' )
    )
    for option in options_require
}
# Include all optional runtime and development requirements.
extras_require['all']		= list( set( sum( extras_require.values(), [] )))

# Since setuptools is retiring tests_require, add it as another option (but not included in 'all')
extras_require['tests']		= tests_require


package_dir			= {
    "cpppo":			".",
    "cpppo/server":		"./server",
    "cpppo/server/enip":	"./server/enip",
    "cpppo/remote":		"./remote",
    "cpppo/history":		"./history",
    "cpppo/tools":		"./tools",
    "cpppo/bin":		"./bin",
}

long_description		= """\
# Cpppo: EtherNet/IP CIP for Python

Cpppo speaks EtherNet/IP CIP, the protocol of Allen-Bradley ControlLogix and
CompactLogix controllers and many other industrial devices, in pure Python.
Use it as a PLC client, as a Logix controller simulator, or as the
EtherNet/IP interface of your own device.

- **Read and write Logix tags** by name, and Get or Set Attributes of any CIP
  object, from Python or the command line, using unconnected or Class 3
  connected messaging; pipeline many requests over one connection.
- **Simulate a ControlLogix controller** to test HMI, SCADA and client code
  without hardware: atomic and array tags, structures (UDTs) and their
  members, Logix STRINGs, Read/Write Tag [Fragmented], and the tag list that
  clients such as pylogix upload.
- **Build an EtherNet/IP Adapter** for a machine or instrument: cyclic Class 1
  (implicit) Input Only I/O, Class 3 explicit commands, and a generated EDS
  file.  Cpppo's Scanner and Adapter are tested against the independent
  OpENer and EIPScanner implementations.
- **Poll and simulate Modbus/TCP and RTU** devices.

## Quick start

    python3 -m pip install cpppo

Serve two Logix tags; then, in another terminal, write and read them:

    enip_server --address 127.0.0.1:44818 'scada=DINT[1000]' real=REAL
    enip_client --print -a 127.0.0.1 'scada[0-2]=(DINT)0,99,0' 'real=(REAL)1.25'
    enip_client --print -a 127.0.0.1 'scada[0-2]' real

Or from Python:

    from contextlib import closing
    from cpppo.server.enip import client

    with closing( client.explicit( '127.0.0.1', timeout=2 )) as connection:
        with connection:
            failures, values = connection.process(
                client.parse_operations( ['scada[0-2]', 'real'] ), timeout=2 )
    print( failures, values )   # 0 [[0, 99, 0], [1.25]]

Cpppo supports Python 3.11 to 3.14; its EtherNet/IP parser and simulators
also run on Python 2.7.  The [README](https://github.com/pjkundert/cpppo#readme)
covers the API, the command-line tools, Class 1 I/O and EDS generation.

## License

Cpppo is free software, under the GNU General Public License version 3 or
later.  If you distribute a product that includes Cpppo and need to keep
your own source code private, a commercial license is available from
[Dominion Research & Development Corp.](https://dominionrnd.com/products/6-cpppo-enip-api/)

Cpppo is not affiliated with or endorsed by Rockwell Automation or ODVA.
Allen-Bradley, ControlLogix and CompactLogix are trademarks of Rockwell
Automation, Inc.; EtherNet/IP and CIP are trademarks of ODVA, Inc.
"""

classifiers			= [
    "Development Status :: 5 - Production/Stable",
    "Intended Audience :: Developers",
    "Intended Audience :: Manufacturing",
    "Environment :: Console",
    "Environment :: Web Environment",
    "Operating System :: OS Independent",
    "Programming Language :: Python :: 2",
    "Programming Language :: Python :: 2.7",
    "Programming Language :: Python :: 3",
    "Programming Language :: Python :: 3.11",
    "Programming Language :: Python :: 3.12",
    "Programming Language :: Python :: 3.13",
    "Programming Language :: Python :: 3.14",
    "Topic :: Scientific/Engineering :: Interface Engine/Protocol Translator",
    "Topic :: Software Development :: Libraries :: Python Modules",
    "Topic :: Software Development :: Testing :: Mocking",
    "Topic :: System :: Hardware",
    "Topic :: System :: Networking",
]

keywords			= [
    "EtherNet/IP", "EtherNetIP", "ENIP", "CIP", "Logix", "ControlLogix",
    "CompactLogix", "Allen-Bradley", "Rockwell", "PLC", "simulator", "SCADA",
    "HMI", "industrial automation", "Modbus", "protocol parser", "cpppo",
]

project_urls			= {
    "Documentation":		"https://github.com/pjkundert/cpppo#readme",
    "Source":			"https://github.com/pjkundert/cpppo",
    "Issues":			"https://github.com/pjkundert/cpppo/issues",
    "Commercial License":	"https://dominionrnd.com/products/6-cpppo-enip-api/",
}

setup(
    name			= "cpppo",
    version			= __version__,
    install_requires		= install_requires,
    tests_require		= tests_require,
    extras_require		= extras_require,
    packages			= package_dir.keys(),
    package_dir			= package_dir,
    package_data		= {"cpppo/server/enip": ["simulator_example.cfg"]},
    zip_safe			= False,
    entry_points		= entry_points,
    author			= "Perry Kundert",
    author_email		= "perry@hardconsulting.com",
    description			= "EtherNet/IP CIP client, Logix PLC simulator and I/O adapter for Allen-Bradley (Rockwell) controllers",
    long_description		= long_description,
    long_description_content_type = "text/markdown",
    license_expression		= "GPL-3.0-or-later OR LicenseRef-Cpppo-Commercial",
    license_files		= [ "LICENSE", "COPYING" ],
    keywords			= keywords,
    url				= "https://github.com/pjkundert/cpppo",
    project_urls		= project_urls,
    classifiers			= classifiers,
)
