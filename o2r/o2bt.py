import struct
import queue

from .defines import *

from bleak import BleakScanner, BleakClient
import asyncio
import functools
from .o2pkt import o2pkt

class O2BTDevice(BleakClient):
  def busy(self):
    return self.pkt is not None

  def send_packet(self, pkt):
    self.pkt_queue.put(pkt)
    self._start_packet()

  def _start_packet(self):
    if self.pkt is None:
      try:
        self.pkt = self.pkt_queue.get(False)
      except:
        return

      pstr = self.pkt.packetify()

      if self.manager.verbose > 3:
        print(f"[{self.name}] Sending {pstr.hex()}")

      asyncio.ensure_future(self._go_send(pstr))

  async def _go_send(self, buf):
    if self.disconnect_pending or not self.is_connected:
      return

    await self.write_gatt_char(self.write, buf[:20])

    if self.manager.verbose > 4:
      print(f"[{self.name}] Characteristic {self.write.uuid} write value performed")

    if len(buf) > 20:
      asyncio.ensure_future(self._go_send(buf[20:]))

  async def _go_get_services(self):
    if self.disconnect_pending or not self.is_connected:
      return

    # BleakClient.get_services() was removed; services are resolved during
    # connect() and exposed as a property.
    services = self.services

    if self.manager.verbose > 1:
      print(f"[{self.name}] Resolved services")
      for service in services:
        print(f"[{self.name}]\tService [{service.uuid}]")
        for characteristic in service.characteristics:
          print(f"[{self.name}]\t\tCharacteristic [{characteristic.uuid}]")
          for descriptor in characteristic.descriptors:
            value = await self.read_gatt_descriptor(descriptor.handle)
            print(f"[{self.name}]\t\t\tDescriptor [{descriptor.uuid}] ({value})")

    for s in self.services:
      if s.uuid == BLE_SERVICE_UUID:
        for c in s.characteristics:
          if c.uuid == BLE_READ_UUID:
            asyncio.ensure_future(self._go_enable_notifications(c))
          elif c.uuid == BLE_WRITE_UUID:
            self.write = c

  async def _go_enable_notifications(self, characteristic):
    async def on_characteristic_value_updated(sender, value):
      if self.manager.verbose > 4:
        print(f"[{self.name}] Characteristic {characteristic.uuid} updated: {value}")

      if self.pkt is None:
        print(f"[{self.name}] Received unexpected data! {value} {characteristic}")
        return

      res = self.pkt.recv( value )
      if res is False: # waiting for more data
        if self.manager.verbose > 4:
          print(f"[{self.name}] Need more data")
        return

      if self.manager.verbose > 3:
        print(f"[{self.name}] Final recv: {self.pkt.recv_buf.hex()}")

      self.manager.queue.put_nowait((self.mac_address, "BTDATA", self.pkt))
      self.pkt = None
      self._start_packet()

    if self.disconnect_pending or not self.is_connected:
      return

    await self.start_notify(characteristic, on_characteristic_value_updated)

    if self.manager.verbose > 3:
      print(f"[{self.name}] Characteristic {characteristic.uuid} enabled notifications")

    self.manager.queue.put_nowait((self.mac_address, "READY",
      {"name": self.name, "mac": self.address, "self": self, "verbose": self.manager.verbose,
      "send": self.send_packet, "busy": self.busy, "disconnect": self.disconnect }))

  async def _go_connect(self):
    if self.is_connected:
      return

    # BleakClient.connect() returned True on success in older bleak; modern
    # versions return None and raise on failure. Testing the return value made
    # every successful connection look like a failure - check the state instead.
    await super().connect()
    if self.is_connected:
      print(f"[{self.name}] Connected")
      asyncio.ensure_future(self._go_get_services())
    else:
      print(f"[{self.name}] Connection failed")

  def connect(self):
    # https://stackoverflow.com/questions/59481105/typeerror-an-asyncio-future-a-coroutine-or-an-awaitable-is-required
    asyncio.ensure_future(self._go_connect())

  async def disconnect_async(self):
    if not self.is_connected:
      return

    print(f"[{self.name}] Disconnecting")
    await super().disconnect()

  def disconnect(self):
    self.disconnect_pending = True
    #asyncio.get_event_loop().run_until_complete(self.disconnect_async())
    asyncio.ensure_future(self.disconnect_async())

  def on_disconnect(self):
    print(f"[{self.name}] Disconnected")
    self.manager.queue.put_nowait((self.mac_address, "DISCONNECT", self))

# also see https://stackoverflow.com/questions/51762227/how-to-call-a-async-function-from-a-synchronized-code-python
class O2DeviceManager:
  def __init__(self):
    self.pipe_down = []
    self.devices = {}
    # bleak >=0.22 removed register_detection_callback(); the callback is now
    # passed to the constructor. (Deprecated in 0.20, removed in 0.22.)
    self.scanner = BleakScanner(detection_callback=self.on_detection)

  async def start_discovery(self):
    await self.scanner.start()

  async def stop_discovery(self):
    await self.scanner.stop()

  def on_detection(self, device, advertisement_data):
    if device.address not in self.devices:
      name = device.name or device.address
      # BLEDevice.metadata was removed in modern bleak too - service UUIDs now
      # arrive on the advertisement data instead of the device object.
      uuids = getattr(advertisement_data, "service_uuids", None) or None
      if self.verbose > 4 and device.address not in self.pipe_down:
        print(f"Considering {device.address} {name} {uuids}")
        self.pipe_down.append(device.address)

      valid = False
      if uuids is not None and BLE_MATCH_UUID in uuids and BLE_SERVICE_UUID in uuids:
        valid = True
      else:
        # We might not have the list of UUIDs yet, so also check by name
        names = ("Checkme_O2", "CheckO2", "SleepU", "SleepO2", "O2Ring", "WearO2", "KidsO2", "BabyO2", "Oxylink")
        for n in names:
          if n in name:
            if self.verbose > 1:
              print(f"Found device by name: {n}")
            valid = True
            break

      if not valid:
        return

      print(f"Adding device {device.address}")

      dev = O2BTDevice(address_or_ble_device=device, timeout=10.0, disconnected_callback=O2BTDevice.on_disconnect)
      dev.mac_address = device.address
      dev.manager = self
      # BleakClient.name became a READ-ONLY property in modern bleak, so the
      # original assignment raises AttributeError. Keep our own attribute; the
      # inherited self.name still resolves to the advertised name for logging.
      dev.o2_name = name
      dev.notified = False
      # BLEDevice.rssi was removed too - RSSI now arrives on the advertisement.
      _rssi = getattr(advertisement_data, "rssi", None)
      if _rssi is None:
        _rssi = getattr(device, "rssi", None)
      dev.rssi = _rssi if _rssi is not None else -999
      dev.write = None
      dev.disconnect_pending = False
      dev.pkt = None
      dev.pkt_queue = queue.Queue()
      self.devices[device.address] = dev

      dev.connect()
    else:
      dev = self.devices[device.address]

    if device.name is not None and dev.name == device.address:
      dev.o2_name = device.name   # BleakClient.name is read-only in modern bleak

    if getattr(advertisement_data, 'rssi', -999) is not None:
      dev.rssi = getattr(advertisement_data, 'rssi', -999)

    if not dev.disconnect_pending and dev.is_connected and not dev.notified and getattr(advertisement_data, "service_uuids", None) is not None:
      print(f"[{device.address}] Discovered: {dev.name}")

      if self.verbose > 1:
        if len(advertisement_data.service_uuids) > 0:
          print(f"UUIDs: {' '.join(advertisement_data.service_uuids)}")
        else:
          print(f"UUIDs: (none)")

      dev.notified = True
