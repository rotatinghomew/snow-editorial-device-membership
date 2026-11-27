# 加密交稿的设备授权与旧稿接续

编辑室只交换虚构短文和设备索引。公开身份事实与私有设备材料分别由编辑台管理，演练设备证书在本机按需生成。所有记录均为合成资料。

## 合作方输入

- `studio-a` 对应东编辑室的设备和编辑人事。
- `studio-b` 对应西编辑室的设备和供稿许可。
- `archive` 对应素材台的专题索引和历史领用。
- `relay` 对应中转端的封装对象交接事实。

`data/observations.jsonl` 每行是一份来件。`record_id` 为本资料集的来件编号，`relates_to` 为与它关联的其他来件，业务对象编号在 `payload` 中。`observed` 是接到来件的时间，来源提供的业务时刻可能早于它。相同业务流水可以有两份记录，后到的一份可能只补充实际收到的时间，`unknown` 表示来源尚不能确认发生与否。时段取含起点、不含终点的区间。样本中自称的动作或待处理请求只表示提出了请求。

专题的 `separate_parts` 允许独立提供，`joint_parts` 指共同供稿的部分。稿件样本为合成明文输入。`grant` 来自供稿编辑室，范围写在设备及稿段字段中。中转的 `delivery` 是封装对象送达，编辑端的 `opened` 是实际打开回执。设备标签可和本地生成证书的主题对应。

## 本地资料端

使用 Python 3.11 标准库，在项目根目录运行。这个端口提供只读合作方资料。

```sh
python3 transcript.py --port 8091
```

`GET /sources` 返回来件来源。`GET /observations` 返回全部已载入的样本，使用 `source` 可按来件方筛选，`through` 可限定截至哪个观测时刻。直接读文件和读接口使用同一数据格式。

```sh
python3 -m unittest -v
```

## 演练证书

本机 OpenSSL 3 可生成证书，私有材料写入已忽略的目录，证书仅在演练中使用。

```sh
python3 fixture_certs.py --output .local/certs --editorial
```
