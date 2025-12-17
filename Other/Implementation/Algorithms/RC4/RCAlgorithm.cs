using System;
using System.IO;
using System.Threading.Tasks;

namespace CryptoLib.New.Algorithms.RC4
{
    /// <summary>
    /// Реализация алгоритма шифрования RC4.
    /// </summary>
    public sealed class RC4Algorithm : IDisposable
    {
        private const int StateSize = 256;
        private const int DefaultBufferSize = 1024 * 64; // 64 КБ
        
        private byte[] _state; // S-блок
        private int _pointerI;
        private int _pointerJ;
        private bool _disposed;

        /// <summary>
        /// Инициализирует новый экземпляр алгоритма RC4 с указанным ключом.
        /// </summary>
        /// <param name="key">Ключ шифрования (от 1 до 256 байт).</param>
        /// <exception cref="ArgumentException">Вызывается при недопустимом ключе.</exception>
        public RC4Algorithm(byte[] key)
        {
            ValidateKey(key);
            InitializeState(key);
        }

        /// <summary>
        /// Шифрует или дешифрует массив байт (операция симметрична).
        /// Для обратной совместимости с тестами.
        /// </summary>
        public byte[] ProcessData(byte[] data)
        {
            return Process(data);
        }

        /// <summary>
        /// Обрабатывает данные (шифрование/дешифрование).
        /// </summary>
        /// <param name="data">Входные данные для обработки.</param>
        /// <returns>Обработанные данные.</returns>
        public byte[] Process(byte[] data)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            
            return ProcessInternal(data, 0, data.Length);
        }

        /// <summary>
        /// Обрабатывает данные (шифрование/дешифрование) с указанием диапазона.
        /// </summary>
        /// <param name="data">Входные данные для обработки.</param>
        /// <param name="offset">Смещение в массиве данных.</param>
        /// <param name="length">Длина обрабатываемых данных.</param>
        /// <returns>Обработанные данные.</returns>
        public byte[] Process(byte[] data, int offset, int length)
        {
            if (data == null)
                throw new ArgumentNullException(nameof(data));
            
            if (offset < 0 || offset >= data.Length)
                throw new ArgumentOutOfRangeException(nameof(offset));
            
            if (length < 0 || offset + length > data.Length)
                throw new ArgumentOutOfRangeException(nameof(length));
            
            return ProcessInternal(data, offset, length);
        }

        /// <summary>
        /// Асинхронно обрабатывает файл.
        /// </summary>
        /// <param name="inputPath">Путь к входному файлу.</param>
        /// <param name="outputPath">Путь к выходному файлу.</param>
        /// <param name="bufferSize">Размер буфера для чтения/записи (по умолчанию 64 КБ).</param>
        /// <returns>Задача, представляющая асинхронную операцию.</returns>
        /// <exception cref="FileNotFoundException">Вызывается, если входной файл не найден.</exception>
        public async Task ProcessFileAsync(
            string inputPath, 
            string outputPath, 
            int bufferSize = DefaultBufferSize)
        {
            ValidateFileExists(inputPath);
            
            await using var sourceStream = CreateSourceStream(inputPath, bufferSize);
            await using var destinationStream = CreateDestinationStream(outputPath, bufferSize);
            
            await ProcessStreamAsync(sourceStream, destinationStream, bufferSize);
        }

        /// <summary>
        /// Асинхронно шифрует/дешифрует файл.
        /// Для обратной совместимости с тестами.
        /// </summary>
        public async Task ProcessFileAsync(string inputFilePath, string outputFilePath)
        {
            await ProcessFileAsync(inputFilePath, outputFilePath, DefaultBufferSize);
        }

        /// <summary>
        /// Сбрасывает внутреннее состояние алгоритма к начальному.
        /// </summary>
        public void Reset()
        {
            _pointerI = 0;
            _pointerJ = 0;
        }

        public void Dispose()
        {
            if (_disposed) return;
            
            if (_state != null)
            {
                Array.Clear(_state, 0, _state.Length);
            }
            _disposed = true;
        }

        #region Приватные методы

        private static void ValidateKey(byte[] key)
        {
            if (key == null)
                throw new ArgumentNullException(nameof(key));
            
            if (key.Length == 0)
                throw new ArgumentException("Ключ не может быть пустым", nameof(key));
            
            if (key.Length > StateSize)
                throw new ArgumentException($"Длина ключа не может превышать {StateSize} байт", nameof(key));
        }

        private static void ValidateFileExists(string filePath)
        {
            if (!File.Exists(filePath))
                throw new FileNotFoundException($"Файл не найден: {filePath}", filePath);
        }

        private void InitializeState(byte[] key)
        {
            _state = new byte[StateSize];
            
            // Инициализация S-блока
            for (var index = 0; index < StateSize; index++)
                _state[index] = (byte)index;
            
            // KSA (Key Scheduling Algorithm)
            var j = 0;
            for (var i = 0; i < StateSize; i++)
            {
                j = (j + _state[i] + key[i % key.Length]) % StateSize;
                SwapElements(_state, i, j);
            }
            
            Reset();
        }

        private byte[] ProcessInternal(byte[] data, int offset, int length)
        {
            var result = new byte[length];
            
            for (var index = 0; index < length; index++)
            {
                // PRGA (Pseudo-Random Generation Algorithm)
                _pointerI = (_pointerI + 1) % StateSize;
                _pointerJ = (_pointerJ + _state[_pointerI]) % StateSize;
                
                SwapElements(_state, _pointerI, _pointerJ);
                
                var keyByte = _state[(_state[_pointerI] + _state[_pointerJ]) % StateSize];
                
                // XOR с исходными данными
                result[index] = (byte)(data[offset + index] ^ keyByte);
            }
            
            return result;
        }

        private static FileStream CreateSourceStream(string path, int bufferSize)
        {
            return new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
        }

        private static FileStream CreateDestinationStream(string path, int bufferSize)
        {
            return new FileStream(
                path,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize,
                FileOptions.Asynchronous);
        }

        private async Task ProcessStreamAsync(Stream source, Stream destination, int bufferSize)
        {
            var buffer = new byte[bufferSize];
            int bytesRead;
            
            while ((bytesRead = await source.ReadAsync(buffer, 0, bufferSize)) > 0)
            {
                var processedChunk = ProcessInternal(buffer, 0, bytesRead);
                await destination.WriteAsync(processedChunk, 0, bytesRead);
            }
        }

        private static void SwapElements(byte[] array, int firstIndex, int secondIndex)
        {
            (array[firstIndex], array[secondIndex]) = (array[secondIndex], array[firstIndex]);
        }

        #endregion
    }
}