from __future__ import absolute_import
from __future__ import print_function
from __future__ import division

import errno
import logging
import pytest
import struct
import threading

from ...automata import rememberable
from ...dotdict import dotdict, apidict
from .main import main as enip_main
from . import device, logix, parser, slc

has_pycomm3			= False
try:
    import pycomm3
    has_pycomm3			= True
except Exception:
    pass

log				= logging.getLogger( "enip.slc" )

REQUESTOR			= b'\x07\x4d\x00\x78\x56\x34\x12'	# length, Vendor ID, Serial Number


@pytest.fixture
def pccc_parsers():
    """Install the Execute PCCC parsers for a test, restoring any (eg. HART's 0x4B) afterwards."""
    replaced			= slc.register_parsers()
    yield
    slc.restore_parsers( replaced )


def slc_setup():
    """A fresh simulator w/ an N7, F8 and T4 data file, and the PCCC Object."""
    device.lookup_reset() # Flush out any existing CIP Objects for a fresh start
    logix.setup( tags={
        'N7':	dotdict( attribute=device.Attribute( 'N7', parser.INT,  default=[ 10, 20, 30, 40 ] )),
        'F8':	dotdict( attribute=device.Attribute( 'F8', parser.REAL, default=[ 1.5, 2.5 ] )),
        'T4':	dotdict( attribute=device.Attribute( 'T4', parser.INT,  default=[ 0, 1000, 250, 0, 0, 0 ] )),
    })
    slc.PCCC_Object( name="PCCC", instance_id=1 )
    return device.lookup( 0x02, 1 )


def slc_execute( Obj, df1 ):
    """Encode an Execute PCCC request carrying df1, parse it w/ the Logix Message Router's parser,
    process it, and return the reply's DF1 bytes (after the echoed Requestor ID)."""
    request			= dotdict({
        'execute_pccc': { 'data': list( bytearray( REQUESTOR + df1 )) },
        'path': { 'segment': [ dotdict( s ) for s in [ { 'class': 0x67 }, { 'instance': 1 }]]},
    })
    source			= rememberable( slc.PCCC_Object.produce( request ))
    decoded			= dotdict()
    with Obj.parser as machine:
        for m,s in enumerate( machine.run( source=source, data=decoded )):
            pass
    Obj.request( decoded )
    assert decoded.service == 0xCB and decoded.status == 0x00
    reply			= bytes( bytearray( decoded.execute_pccc.data ))
    assert reply[:len( REQUESTOR )] == REQUESTOR
    return reply[len( REQUESTOR ):]


def test_slc_pccc( pccc_parsers ):
    Obj				= slc_setup()

    # Protected Typed Logical Read: N7:1, 2 elements (4 bytes)
    assert slc_execute( Obj, b'\x0f\x00\x01\x00\xa2\x04\x07\x89\x01\x00' ) \
        == b'\x4f\x00\x01\x00' + struct.pack( '<hh', 20, 30 )

    # F8:1, a REAL
    assert slc_execute( Obj, b'\x0f\x00\x02\x00\xa2\x04\x08\x8a\x01\x00' ) \
        == b'\x4f\x00\x02\x00' + struct.pack( '<f', 2.5 )

    # T4:0, the whole 3-word element (control, PRE, ACC); and just ACC, by sub-element
    assert slc_execute( Obj, b'\x0f\x00\x03\x00\xa2\x06\x04\x86\x00\x00' ) \
        == b'\x4f\x00\x03\x00' + struct.pack( '<hhh', 0, 1000, 250 )
    assert slc_execute( Obj, b'\x0f\x00\x04\x00\xa2\x02\x04\x86\x00\x02' ) \
        == b'\x4f\x00\x04\x00' + struct.pack( '<h', 250 )

    # Protected Typed Logical Write: N7:2 = -5; Masked Write: set bit 3 of N7:0
    assert slc_execute( Obj, b'\x0f\x00\x05\x00\xaa\x02\x07\x89\x02\x00' + struct.pack( '<h', -5 )) \
        == b'\x4f\x00\x05\x00'
    assert slc_execute( Obj, b'\x0f\x00\x06\x00\xab\x02\x07\x89\x00\x00' + struct.pack( '<HH', 1 << 3, 0xFFFF )) \
        == b'\x4f\x00\x06\x00'
    assert device.lookup( *device.resolve_tag( 'N7' ))[0:4] == [ 10 | 1 << 3, 20, -5, 40 ]

    # Diagnostic Status: the processor type is at bytes 5-15 of the reply data
    reply			= slc_execute( Obj, b'\x06\x00\x07\x00\x03' )
    assert reply[:4] == b'\x46\x00\x07\x00'
    assert reply[4+5:4+16] == b'1747-L552  '

    # Unknown data file, beyond the end of a file, and an unsupported command
    assert slc_execute( Obj, b'\x0f\x00\x08\x00\xa2\x02\x09\x89\x00\x00' ) == b'\x4f\x50\x08\x00'
    assert slc_execute( Obj, b'\x0f\x00\x09\x00\xa2\x02\x07\x89\x04\x00' ) == b'\x4f\x50\x09\x00'
    assert slc_execute( Obj, b'\x0f\x00\x0a\x00\x67' ) == b'\x4f\x10\x0a\x00'


@pytest.mark.skipif( not has_pycomm3, reason="Needs pycomm3" )
def test_slc_remote_pycomm3( pccc_parsers ):
    """pycomm3's SLCDriver reads and writes the simulator's data files."""
    device.lookup_reset() # Flush out any existing CIP Objects for a fresh start
    slc.PCCC_Object( name="PCCC", instance_id=1 )

    for svrport in range( 44878, 44878+10 ):
        svraddr			= ('127.0.0.1', svrport)
        kwargs			= {
            'argv': [
                '--address',	'%s:%d' % svraddr,
                'N7=INT[10]', 'F8=REAL[10]', 'T4=INT[6]',
            ],
            'server': {
                'control': apidict( 1.0, { 'done': False } ),
            },
        }
        results			= {}

        def client():
            try:
                with pycomm3.SLCDriver( '%s:%d' % svraddr ) as plc:
                    results['type'] = plc.get_processor_type()
                    plc.write( ( 'N7:0', 42 ), ( 'F8:1', 3.25 ), ( 'N7:1/2', True ))
                    results['read'] = [ ( t.tag, t.value, t.error )
                                        for t in plc.read( 'N7:0', 'F8:1', 'N7:1/2', 'N7:0{3}' ) ]
            finally:
                kwargs['server']['control'].done = True

        def idle_service():
            if not idle_service.thrd:
                idle_service.thrd	= threading.Thread( target=client )
                idle_service.thrd.daemon = True
                idle_service.thrd.start()
        idle_service.thrd	= None

        try:
            slc.main( idle_service=idle_service, **kwargs )
        except Exception as exc:
            assert hasattr( exc, 'errno' ) and exc.errno == errno.EADDRINUSE, \
                "Failed to start EtherNet/IP CIP server on {}; failing: {!r}".format( svraddr, exc )
            continue
        idle_service.thrd.join()
        break

    assert results['type'] == '1747-L552'
    assert results['read'] == [
        ( 'N7:0',	42,		None ),
        ( 'F8:1',	3.25,		None ),
        ( 'N7:1/2',	True,		None ),
        ( 'N7:0',	[ 42, 4, 0 ],	None ),
    ]
