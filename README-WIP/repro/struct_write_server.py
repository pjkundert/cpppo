# Usage: python README-WIP/repro/struct_write_server.py
#
# Apply a STRUCT Write Tag (as produced by cpppo's fixed client) to an in-process Logix tag backed
# by udt.STRUCT_typed (the ExampleSensor UDT from udt_test), then read it back.
import logging, os, sys
# Import cpppo from this checkout: the directory containing it (named cpppo) goes on sys.path.
sys.path.insert( 0, os.path.dirname( os.path.dirname( os.path.dirname( os.path.dirname(
    os.path.abspath( __file__ ))))))
import cpppo
from cpppo.server import enip
from cpppo.server.enip import logix, client, parser, device, udt
from cpppo.server.enip import udt_test as U

logging.basicConfig( level=logging.WARNING )
enip.lookup_reset()
tagtype				= U.tagtype_from_tags_json( U.example_tagname )
tagdata				= U.load_data_from_pcap()
records,encoding		= U.parse_check_tag_records( tagdata, U.example_tagname, tagtype )
rec_siz				= tagtype["data_type"]["template"]["structure_size"]
handle				= tagtype["data_type"]["template"].get( "structure_handle" )
print( "UDT %s: %d records x %d bytes, handle %r" % (
    tagtype["data_type"]["name"], len( records ), rec_siz, handle ))

Obj				= logix.Logix( instance_id=1 )
att = Obj.attribute['1']	= device.Attribute( 'Sensor', lambda: udt.STRUCT_typed( data_type=tagtype ), default=records )
device.redirect_tag( 'Sensor', { 'class': Obj.class_id, 'instance': Obj.instance_id, 'attribute': 1 })
print( "Attribute parser structure_tag: %r, len %d" % ( getattr( att.parser, 'structure_tag', None ), len( att )))

def transact( req ):
    raw				= logix.Logix.produce( req )
    data			= cpppo.dotdict()
    with logix.Logix.parser as machine:
        for m,s in machine.run( source=cpppo.rememberable( raw ), data=data ):
            pass
    Obj.request( data )
    return data

# Read element 1 back first, as a sanity check
cli				= client.client.__new__( client.client )
rpy				= transact( cli.read( 'Sensor[1]', elements=1, send=False ))
print( "Read Sensor[1]: status %r, type 0x%04x, structure_tag %r, %d bytes" % (
    rpy.status, rpy.read_frag.type, rpy.read_frag.get( 'structure_tag' ),
    len( rpy.read_frag.data.input ) if 'input' in rpy.read_frag.data else -1 ))
original			= bytes( tagdata[rec_siz:2*rec_siz] )

# Write record 0's bytes into element 1 (Write Tag, then Write Tag Fragmented at offset 0)
new				= bytes( tagdata[:rec_siz] )
assert new != original
for offset in ( None, 0 ):
    rpy				= transact( cli.write( 'Sensor[1]', data=new, elements=1, offset=offset,
                                         tag_type=parser.STRUCT.tag_type, structure_tag=att.parser.structure_tag,
                                         send=False ))
    ctx				= 'write_tag' if offset is None else 'write_frag'
    print( "%-10s Sensor[1]: status %r %r" % ( ctx, rpy.status, rpy.get( 'status_ext' )))
    try:
        stored			= att[1]
        print( "  att[1] is now a %s: %s" % ( type( stored ).__name__, cpppo.reprlib.repr( stored )))
        print( "  len( att ) == %d (was %d)" % ( len( att ), len( records )))
    except Exception as exc:
        print( "  reading att[1] failed: %r" % exc )
    rpy				= transact( cli.read( 'Sensor[1]', elements=1, send=False ))
    got				= bytes( bytearray( rpy.read_frag.data.input )) if rpy.status in ( 0, 6 ) else None
    print( "  read back: status %r; equals written: %r; equals original: %r" % (
        rpy.status, got is not None and got == new[:len( got )], got is not None and got == original[:len( got )] ))

# A wrong structure handle (a Logix STRING's 0x0FCE), and a wrong-sized record, into a fresh tag
for what,handle_,data_ in ( ( "wrong handle", 0x0FCE, new ), ( "short record", att.parser.structure_tag, new[:10] )):
    enip.lookup_reset()
    Obj				= logix.Logix( instance_id=1 )
    att = Obj.attribute['1']	= device.Attribute( 'Sensor', lambda: udt.STRUCT_typed( data_type=tagtype ), default=records )
    device.redirect_tag( 'Sensor', { 'class': Obj.class_id, 'instance': Obj.instance_id, 'attribute': 1 })
    rpy				= transact( cli.write( 'Sensor[1]', data=data_, elements=1, offset=None,
                                         tag_type=parser.STRUCT.tag_type, structure_tag=handle_, send=False ))
    print( "%-12s: status %r; att[1] is now %r" % ( what, rpy.status, cpppo.reprlib.repr( att[1] )))
